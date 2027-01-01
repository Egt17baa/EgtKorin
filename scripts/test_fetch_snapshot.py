#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for fetch_snapshot.py. Network: only a local http.server on 127.0.0.1.
Uses the real `korin` CLI (built on demand) and a throwaway key generated per run."""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_snapshot as fsn  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
KORIN = None
TMP = None


def setUpModule():
    global KORIN, TMP
    KORIN = Path(os.environ.get("KORIN_BIN", ROOT / "core/target/debug/korin"))
    if not KORIN.is_file():
        subprocess.run(["cargo", "build", "-p", "korin-cli", "--locked"], cwd=ROOT / "core", check=True)
    TMP = tempfile.TemporaryDirectory()
    keys = Path(TMP.name)
    subprocess.run([str(KORIN), "keygen", "--public", str(keys / "pub"), "--secret", str(keys / "sec")],
                   check=True, capture_output=True)
    subprocess.run([str(KORIN), "keygen", "--public", str(keys / "pub2"), "--secret", str(keys / "sec2")],
                   check=True, capture_output=True)


def tearDownModule():
    TMP.cleanup()


def sign(manifest_path, sig_path, secret="sec"):
    subprocess.run([str(KORIN), "manifest", "sign", "--secret", str(Path(TMP.name) / secret),
                    "--out", str(sig_path), str(manifest_path)], check=True, capture_output=True)


def make_release(dest, lists, secret="sec", size_override=None, sha_override=None,
                 generated_at="2026-12-04T00:00:00Z"):
    """Write manifest.json, manifest.sig and the list files (fabricated bytes) to dest."""
    dest.mkdir(parents=True, exist_ok=True)
    entries = []
    for i, (name, data) in enumerate(lists.items()):
        (dest / name).write_bytes(data)
        entries.append({
            "id": "l%d" % i, "kind": "ads", "file": name,
            "sha256": (sha_override or {}).get(name, hashlib.sha256(data).hexdigest()),
            "size": (size_override or {}).get(name, len(data)),
            "sources": [{"name": "Test", "url": "https://example.org/x", "license": "MIT"}],
        })
    doc = {"format": 1, "generated_at": generated_at, "lists": entries}
    (dest / "manifest.json").write_text(json.dumps(doc, indent=2) + "\n")
    sign(dest / "manifest.json", dest / "manifest.sig", secret)


def write_lock(path, manifest_path, generated_at="2026-12-04T00:00:00Z"):
    sha = hashlib.sha256(Path(manifest_path).read_bytes()).hexdigest()
    path.write_text("# test lock\nmanifest_sha256=%s\ngenerated_at=%s\n" % (sha, generated_at))
    return sha


LISTS = {"ads-aaaa.kfl": b"fabricated list one\n", "phish-bbbb.kfl": b"fabricated list two\n" * 10}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.server.files.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.path == getattr(self.server, "cut", None):
            # Half of the body, and the connection is closed.
            self.close_connection = True
            body = body[:len(body) // 2]
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.out = self.root / "out"

    def cli(self, *extra):
        argv = ["--public", str(Path(TMP.name) / "pub"), "--korin", str(KORIN), "--out", str(self.out), *extra]
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = fsn.main(argv)
        return code, err.getvalue()

    def listing(self):
        return sorted(p.name for p in self.out.iterdir()) if self.out.exists() else None

    def assertNothingWritten(self):
        self.assertFalse(self.out.exists())
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith("out")], [])


class FromDirTests(Base):
    def setUp(self):
        super().setUp()
        self.rel = self.root / "rel"
        make_release(self.rel, LISTS)

    def test_valid_directory_is_copied(self):
        code, _ = self.cli("--from", str(self.rel))
        self.assertEqual(code, 0)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *LISTS]))
        for name, data in LISTS.items():
            self.assertEqual((self.out / name).read_bytes(), data)

    def test_altered_signature_writes_nothing(self):
        sig = bytearray((self.rel / "manifest.sig").read_bytes())
        sig[0] ^= 1
        (self.rel / "manifest.sig").write_bytes(bytes(sig))
        code, err = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertIn("verification failed", err)
        self.assertNothingWritten()

    def test_signed_with_another_key_is_rejected(self):
        make_release(self.rel, LISTS, secret="sec2")
        code, _ = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertNothingWritten()

    def rotation(self, *keys, secret="sec"):
        """The code and the error of a snapshot signed with `secret`, with these public keys accepted."""
        make_release(self.rel, LISTS, secret=secret)
        argv = ["--public", *[str(Path(TMP.name) / k) for k in keys], "--korin", str(KORIN), "--out", str(self.out),
                "--from", str(self.rel)]
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            return fsn.main(argv), err.getvalue()

    def test_in_a_rotation_the_old_key_and_the_new_one_are_accepted_and_no_other(self):
        for secret in ("sec", "sec2"):
            for keys in (("pub", "pub2"), ("pub2", "pub")):
                self.assertEqual((0, ""), self.rotation(*keys, secret=secret), (secret, keys))
        for name in ("pub3", "sec3"):
            self.addCleanup((Path(TMP.name) / name).unlink)
        subprocess.run([str(KORIN), "keygen", "--public", str(Path(TMP.name) / "pub3"), "--secret",
                        str(Path(TMP.name) / "sec3")], check=True, capture_output=True)
        before = (self.out / "manifest.sig").read_bytes()
        code, err = self.rotation("pub", "pub2", secret="sec3")
        self.assertEqual(1, code)
        self.assertIn("verification failed", err)
        self.assertEqual(before, (self.out / "manifest.sig").read_bytes())

    def test_the_reproducible_job_gives_it_every_key_of_the_repository(self):
        text = (ROOT / ".github" / "workflows" / "android.yml").read_text(encoding="utf-8")
        self.assertEqual(1, text.count("scripts/fetch_snapshot.py"))
        self.assertIn("scripts/fetch_snapshot.py --public data/keys/*.pub ", text)

    def test_a_key_that_is_missing_or_is_no_key_is_an_error_whatever_the_others_say(self):
        bad = Path(TMP.name) / "bad"
        self.addCleanup(bad.unlink)
        for text in ("", "xx\n", "A" * 64 + "\n", "a" * 65, "# no key\n"):
            bad.write_text(text)
            self.assertEqual(1, self.rotation("pub", "bad")[0], text)
        bad.write_bytes(b"\xff\xfe")
        self.assertEqual(1, self.rotation("pub", "bad")[0])
        self.assertEqual(1, self.rotation("pub", "absent")[0])
        self.assertEqual(1, self.rotation(*["pub"] * 9)[0])
        self.assertNothingWritten()

    def test_altered_manifest_is_rejected(self):
        m = self.rel / "manifest.json"
        m.write_text(m.read_text().replace("2026-12-04", "2026-12-05"))
        code, _ = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertNothingWritten()

    def test_different_sha256_is_rejected(self):
        make_release(self.rel, LISTS, sha_override={"ads-aaaa.kfl": "0" * 64})
        code, err = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertIn("sha256", err)
        self.assertNothingWritten()

    def test_tampered_list_bytes_are_rejected(self):
        (self.rel / "ads-aaaa.kfl").write_bytes(b"fabricated list ONE\n")  # same length
        code, err = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertIn("sha256", err)
        self.assertNothingWritten()

    def test_size_mismatch_is_rejected(self):
        make_release(self.rel, LISTS, size_override={"ads-aaaa.kfl": 3})
        code, err = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertIn("size", err)
        self.assertNothingWritten()

    def test_missing_list_is_rejected(self):
        (self.rel / "phish-bbbb.kfl").unlink()
        code, _ = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertNothingWritten()

    def test_oversized_manifest_is_rejected_before_reading(self):
        (self.rel / "manifest.json").write_bytes(b" " * (fsn.MAX_MANIFEST + 1))
        code, err = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertIn("size", err)
        self.assertNothingWritten()

    def test_symlinked_list_is_rejected(self):
        (self.rel / "ads-aaaa.kfl").unlink()
        (self.root / "elsewhere").write_bytes(LISTS["ads-aaaa.kfl"])
        (self.rel / "ads-aaaa.kfl").symlink_to(self.root / "elsewhere")
        code, _ = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertNothingWritten()

    def test_failure_keeps_a_previous_output_intact(self):
        self.assertEqual(self.cli("--from", str(self.rel))[0], 0)
        (self.rel / "manifest.sig").write_bytes(b"\0" * 64)
        self.assertEqual(self.cli("--from", str(self.rel))[0], 1)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *LISTS]))
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith("out")], ["out"])

    def test_success_replaces_a_previous_output(self):
        self.out.mkdir()
        (self.out / "stale.kfl").write_bytes(b"old")
        self.assertEqual(self.cli("--from", str(self.rel))[0], 0)
        self.assertNotIn("stale.kfl", self.listing())

    def test_output_root_holds_only_the_output_dir_after_success_and_failure(self):
        root = self.root / "assets"
        self.out = root / "lists"
        self.assertEqual(self.cli("--from", str(self.rel))[0], 0)
        self.assertEqual(self.cli("--from", str(self.rel))[0], 0)  # replacing an existing output
        self.assertEqual([p.name for p in root.iterdir()], ["lists"])
        (self.rel / "manifest.sig").write_bytes(b"\0" * 64)
        self.assertEqual(self.cli("--from", str(self.rel))[0], 1)
        self.assertEqual([p.name for p in root.iterdir()], ["lists"])

    def test_failed_first_run_leaves_the_output_root_empty(self):
        root = self.root / "assets"
        self.out = root / "lists"
        (self.rel / "manifest.sig").write_bytes(b"\0" * 64)
        self.assertEqual(self.cli("--from", str(self.rel))[0], 1)
        self.assertEqual(list(root.iterdir()), [])

    def test_missing_directory_is_an_error(self):
        code, _ = self.cli("--from", str(self.root / "nope"))
        self.assertEqual(code, 1)
        self.assertNothingWritten()


class DownloadTests(Base):
    def setUp(self):
        super().setUp()
        self.rel = self.root / "rel"
        make_release(self.rel, LISTS)
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.files = {"/lists-current/" + p.name: p.read_bytes() for p in self.rel.iterdir()}
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = "http://127.0.0.1:%d/lists-current/" % self.server.server_port

    def test_download_ok(self):
        code, _ = self.cli("--base-url", self.base)
        self.assertEqual(code, 0)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *LISTS]))
        self.assertEqual((self.out / "ads-aaaa.kfl").read_bytes(), LISTS["ads-aaaa.kfl"])

    def test_a_body_cut_half_way_is_a_failed_download(self):
        for name in ("manifest.json", "ads-aaaa.kfl"):
            self.server.cut = "/lists-current/" + name
            code, err = self.cli("--base-url", self.base)
            self.assertEqual(code, 1)
            self.assertIn("%s: download failed (IncompleteRead)" % name, err)
            self.assertNothingWritten()

    def test_altered_signature_writes_nothing(self):
        self.server.files["/lists-current/manifest.sig"] = b"\x01" * 64
        code, _ = self.cli("--base-url", self.base)
        self.assertEqual(code, 1)
        self.assertNothingWritten()

    def test_different_sha256_writes_nothing(self):
        self.server.files["/lists-current/phish-bbbb.kfl"] = b"x" * len(LISTS["phish-bbbb.kfl"])
        code, err = self.cli("--base-url", self.base)
        self.assertEqual(code, 1)
        self.assertIn("sha256", err)
        self.assertNothingWritten()

    def test_longer_body_than_declared_size_is_rejected(self):
        self.server.files["/lists-current/ads-aaaa.kfl"] = LISTS["ads-aaaa.kfl"] + b"extra"
        code, err = self.cli("--base-url", self.base)
        self.assertEqual(code, 1)
        self.assertIn("larger", err)
        self.assertNothingWritten()

    def test_oversized_manifest_is_rejected(self):
        self.server.files["/lists-current/manifest.json"] = b" " * (fsn.MAX_MANIFEST + 10)
        code, err = self.cli("--base-url", self.base)
        self.assertEqual(code, 1)
        self.assertIn("larger", err)
        self.assertNothingWritten()

    def test_missing_file_is_404(self):
        del self.server.files["/lists-current/ads-aaaa.kfl"]
        code, _ = self.cli("--base-url", self.base)
        self.assertEqual(code, 1)
        self.assertNothingWritten()

    def test_plain_http_to_a_remote_host_is_refused(self):
        code, err = self.cli("--base-url", "http://example.org/lists-current/")
        self.assertEqual(code, 1)
        self.assertIn("https", err)
        self.assertNothingWritten()

    def test_invalid_repo_is_refused(self):
        code, _ = self.cli("--repo", "a/b/../c")
        self.assertEqual(code, 1)


# Source licences per kind in the signed manifest: trackers has GPL data, so its output licence is GPL-3.0-only.
KIND_LICENCES = {"trackers": ["GPL-3.0-only", "MIT"]}


def make_kinds_release(dest, lists, licences=None, bundles=None, kind_licences=None):
    """A signed release whose lists have the kind of their name's prefix (source licences from `kind_licences`,
    default KIND_LICENCES, otherwise MIT), plus list-licences.json (licences: the parsed document, or None for none)
    and the source assets in `bundles` ({name: bytes})."""
    dest.mkdir(parents=True, exist_ok=True)
    entries = []
    for name, data in lists.items():
        (dest / name).write_bytes(data)
        kind = name.split("-")[0]
        srcs = [{"name": "Test %d" % i, "url": "https://example.org/%d" % i, "license": lic}
                for i, lic in enumerate((KIND_LICENCES if kind_licences is None else kind_licences).get(kind, ["MIT"]))]
        entries.append({"id": kind, "kind": kind, "file": name,
                        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "sources": srcs})
    (dest / "manifest.json").write_text(json.dumps({"format": 1, "generated_at": "2026-12-04T00:00:00Z",
                                                    "lists": entries}, indent=2) + "\n")
    sign(dest / "manifest.json", dest / "manifest.sig")
    if licences is not None:
        (dest / "list-licences.json").write_text(json.dumps(licences, indent=2) + "\n")
    for name, data in (bundles or {}).items():
        (dest / name).write_bytes(data)


KLISTS = {"ads-aaaaaaaaaaaaaaaa.kfl": b"ads list\n", "trackers-cccccccccccccccc.kfl": b"trackers list\n"}
BUNDLE_NAME = "source-trackers-cccccccccccccccc.tar.gz"
BUNDLE = b"\x1f\x8b fabricated source asset"


def licences_doc(bundle=BUNDLE, name=BUNDLE_NAME, trackers_file="trackers-cccccccccccccccc.kfl"):
    return {"format": 1, "lists": {
        "ads": {"file": "ads-aaaaaaaaaaaaaaaa.kfl", "license": "Apache-2.0", "source": None},
        "trackers": {"file": trackers_file, "license": "GPL-3.0-only",
                     "source": {"name": name, "sha256": hashlib.sha256(bundle).hexdigest()}}}}


class ListLicencesTests(Base):
    """Plan 5c Task 13: list-licences.json and the source assets of the snapshot's copyleft lists go next to the
    snapshot (--legal-out), never inside it, for the APK release to attach."""

    def setUp(self):
        super().setUp()
        self.rel = self.root / "rel"
        self.legal = self.root / "legal"

    def run_from(self):
        return self.cli("--from", str(self.rel), "--legal-out", str(self.legal))

    def test_snapshot_fetch_keeps_source_bundles_of_its_copyleft_lists(self):
        make_kinds_release(self.rel, KLISTS, licences_doc(), {BUNDLE_NAME: BUNDLE})
        code, err = self.run_from()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *KLISTS]))
        self.assertEqual(sorted(p.name for p in self.legal.iterdir()), sorted(["list-licences.json", BUNDLE_NAME]))
        self.assertEqual((self.legal / BUNDLE_NAME).read_bytes(), BUNDLE)
        self.assertEqual(json.loads((self.legal / "list-licences.json").read_text()), licences_doc())

    def test_source_bundle_whose_sha256_does_not_match_writes_nothing(self):
        make_kinds_release(self.rel, KLISTS, licences_doc(), {BUNDLE_NAME: BUNDLE + b"x"})
        code, err = self.run_from()
        self.assertEqual(code, 1)
        self.assertIn("sha256", err)
        self.assertNothingWritten()
        self.assertFalse(self.legal.exists())

    def test_list_licences_must_name_the_signed_manifest_files(self):
        for doc in (licences_doc(trackers_file="trackers-dddddddddddddddd.kfl"),
                    licences_doc(name="source-trackers-dddddddddddddddd.tar.gz"),
                    licences_doc(name="../x.tar.gz"),
                    {"format": 1, "lists": {"ads": {"file": "ads-aaaaaaaaaaaaaaaa.kfl", "license": "GPL-3.0-only",
                                                    "source": None}}},
                    {"format": 1, "lists": {"ads": {"file": "ads-aaaaaaaaaaaaaaaa.kfl", "license": "Apache-2.0",
                                                    "source": {"name": "source-ads-aaaaaaaaaaaaaaaa.tar.gz",
                                                               "sha256": "0" * 64}}}},
                    {"format": 2, "lists": {}}, {"lists": {}}, [], {"format": 1, "lists": {"ads": "x"}}):
            with self.subTest(doc=doc):
                make_kinds_release(self.rel, KLISTS, doc, {BUNDLE_NAME: BUNDLE})
                code, err = self.run_from()
                self.assertEqual(code, 1, err)
                self.assertIn("list-licences.json", err)
                self.assertNothingWritten()
        (self.rel / "list-licences.json").write_text('{"format": 1, "format": 1, "lists": {}}')
        self.assertEqual(self.run_from()[0], 1)

    def test_list_licences_must_agree_with_the_licences_the_signed_manifest_implies(self):
        wrong = licences_doc()
        wrong["lists"]["trackers"] = {"file": "trackers-cccccccccccccccc.kfl", "license": "Apache-2.0", "source": None}
        cc = licences_doc()
        cc["lists"]["trackers"]["license"] = "CC-BY-SA-4.0"
        missing = licences_doc()
        del missing["lists"]["ads"]
        extra = licences_doc()
        extra["lists"]["phishing"] = {"file": "phishing-eeeeeeeeeeeeeeee.kfl", "license": "Apache-2.0", "source": None}
        for name, doc in (("licence_that_does_not_match_the_manifest", wrong), ("other copyleft licence", cc),
                          ("a_list_is_missing", missing), ("a list the manifest lacks", extra)):
            with self.subTest(name):
                make_kinds_release(self.rel, KLISTS, doc, {BUNDLE_NAME: BUNDLE})
                code, err = self.run_from()
                self.assertEqual(code, 1, err)
                self.assertIn("list-licences.json", err)
                self.assertNothingWritten()
                self.assertFalse(self.legal.exists())

    def test_list_licences_missing_with_a_copyleft_list_is_an_error(self):
        make_kinds_release(self.rel, KLISTS, None, {BUNDLE_NAME: BUNDLE})
        code, err = self.run_from()
        self.assertEqual(code, 1, err)
        self.assertIn("list-licences.json", err)
        self.assertNothingWritten()
        self.assertFalse(self.legal.exists())

    def test_manifest_licences_outside_the_table_are_an_error(self):
        make_kinds_release(self.rel, KLISTS, licences_doc(), {BUNDLE_NAME: BUNDLE},
                           kind_licences={"trackers": ["GPL-2.0-only"]})
        code, err = self.run_from()
        self.assertEqual(code, 1, err)
        self.assertNothingWritten()

    def test_refuse_copyleft_fails_the_build_while_the_apk_release_does_not_attach_sources(self):
        # Review 13 m-r1-1: until the APK release attaches the source assets (Task 25 Step 4), a copyleft list
        # in the APK would make «su fuente se adjunta» false; the Gradle build passes --refuse-copyleft.
        make_kinds_release(self.rel, KLISTS, licences_doc(), {BUNDLE_NAME: BUNDLE})
        code, err = self.cli("--from", str(self.rel), "--legal-out", str(self.legal), "--refuse-copyleft")
        self.assertEqual(code, 1)
        self.assertIn("does not attach their source assets yet", err)
        self.assertIn("trackers", err)
        self.assertNothingWritten()
        self.assertFalse(self.legal.exists())
        make_kinds_release(self.rel, KLISTS, licences_doc(), {BUNDLE_NAME: BUNDLE}, kind_licences={})
        (self.rel / "list-licences.json").unlink()
        code, err = self.cli("--from", str(self.rel), "--legal-out", str(self.legal), "--refuse-copyleft")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *KLISTS]))

    def test_without_list_licences_the_legal_dir_is_empty(self):
        # Only when every list of the snapshot is permissive: nothing has to be attached.
        make_kinds_release(self.rel, KLISTS, kind_licences={})
        code, err = self.run_from()
        self.assertEqual(code, 0, err)
        self.assertEqual(list(self.legal.iterdir()), [])
        # Without --legal-out nothing of it is read or written (today's builds).
        make_kinds_release(self.rel, KLISTS, licences_doc(), {BUNDLE_NAME: BUNDLE + b"x"})
        code, err = self.cli("--from", str(self.rel))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *KLISTS]))

    def test_download_keeps_source_bundles_and_tolerates_a_release_without_list_licences(self):
        make_kinds_release(self.rel, KLISTS, licences_doc(), {BUNDLE_NAME: BUNDLE})
        server = HTTPServer(("127.0.0.1", 0), Handler)
        server.files = {"/lists-current/" + p.name: p.read_bytes() for p in self.rel.iterdir()}
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = "http://127.0.0.1:%d/lists-current/" % server.server_port
        code, err = self.cli("--base-url", base, "--legal-out", str(self.legal))
        self.assertEqual(code, 0, err)
        self.assertEqual((self.legal / BUNDLE_NAME).read_bytes(), BUNDLE)
        del server.files["/lists-current/" + BUNDLE_NAME]
        code, err = self.cli("--base-url", base, "--legal-out", str(self.legal))
        self.assertEqual(code, 1)
        self.assertEqual((self.legal / BUNDLE_NAME).read_bytes(), BUNDLE)  # the previous output is kept
        del server.files["/lists-current/list-licences.json"]
        code, err = self.cli("--base-url", base, "--legal-out", str(self.legal))
        self.assertEqual(code, 1)  # a copyleft list and no list-licences.json
        self.assertEqual((self.legal / BUNDLE_NAME).read_bytes(), BUNDLE)
        permissive = self.root / "permissive"
        make_kinds_release(permissive, KLISTS, kind_licences={})
        server.files = {"/lists-current/" + p.name: p.read_bytes() for p in permissive.iterdir()}
        code, err = self.cli("--base-url", base, "--legal-out", str(self.legal))
        self.assertEqual(code, 0, err)
        self.assertEqual(list(self.legal.iterdir()), [])


class CautionKindsTests(Base):
    """Plan 5c Task 11: a snapshot with the caution kinds of the link checker (shorteners, hosting, psl) verifies with
    korin and is written whole; an entry of a kind this version does not know is neither fetched nor written
    (ignored whole; the app ignores it too)."""

    CAUTION = {"ads-aaaaaaaaaaaaaaaa.kfl": b"ads list\n", "shorteners-bbbbbbbbbbbbbbbb.kfl": b"shorteners list\n",
               "hosting-cccccccccccccccc.kfl": b"hosting list\n", "psl-dddddddddddddddd.kps": b"KPS1\ncom\n"}
    LICENCES = {"shorteners": ["Unlicense", "Apache-2.0"], "hosting": ["Unlicense", "Apache-2.0"], "psl": ["MPL-2.0"]}

    def setUp(self):
        super().setUp()
        self.rel = self.root / "rel"
        self.legal = self.root / "legal"

    def test_snapshot_with_caution_kinds_verifies(self):
        bundle_name, bundle = "source-psl-dddddddddddddddd.tar.gz", b"\x1f\x8b fabricated psl source asset"
        make_kinds_release(self.rel, self.CAUTION, kind_licences=self.LICENCES)
        rows = fsn.publish_lists.list_rows(json.loads((self.rel / "manifest.json").read_text()))
        self.assertEqual([r[0] for r in rows], ["ads", "shorteners", "hosting", "psl"])
        self.assertEqual([r[3] for r in rows], [None, None, None, bundle_name])
        (self.rel / "list-licences.json").write_bytes(fsn.publish_lists.list_licences_json(rows, {bundle_name: bundle}))
        (self.rel / bundle_name).write_bytes(bundle)
        code, err = self.cli("--from", str(self.rel), "--legal-out", str(self.legal))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *self.CAUTION]))
        for name, data in self.CAUTION.items():
            self.assertEqual((self.out / name).read_bytes(), data)
        self.assertEqual(sorted(p.name for p in self.legal.iterdir()), sorted(["list-licences.json", bundle_name]))

    def test_fetch_snapshot_accepts_withheld_manifest(self):
        # Plan 5c Task FP-3, amendment 67: a signed manifest that withholds a kind verifies and is written whole.
        self.rel.mkdir()
        data = b"ads list\n"
        (self.rel / "ads-aaaaaaaaaaaaaaaa.kfl").write_bytes(data)
        entry = {"id": "ads", "kind": "ads", "file": "ads-aaaaaaaaaaaaaaaa.kfl",
                 "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                 "sources": [{"name": "T", "url": "https://example.org/a", "license": "MIT"}]}
        (self.rel / "manifest.json").write_text(json.dumps({"format": 1, "generated_at": "2026-12-04T00:00:00Z",
                                                            "lists": [entry], "withheld": ["phishing"]}) + "\n")
        sign(self.rel / "manifest.json", self.rel / "manifest.sig")
        code, err = self.cli("--from", str(self.rel), "--legal-out", str(self.legal))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), ["ads-aaaaaaaaaaaaaaaa.kfl", "manifest.json", "manifest.sig"])

    def test_fetch_snapshot_accepts_an_incomplete_list_and_warns(self):
        self.rel.mkdir()
        data = b"hashes list\n"
        (self.rel / "hashes-aaaaaaaaaaaaaaaa.khs").write_bytes(data)
        entry = {"id": "hashes", "kind": "hashes", "file": "hashes-aaaaaaaaaaaaaaaa.khs",
                 "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                 "sources": [{"name": "T", "url": "https://example.org/a", "license": "MIT"}]}
        doc = {"format": 1, "generated_at": "2026-12-04T00:00:00Z", "lists": [entry]}
        for extra, said in (({"incomplete": ["hashes"]}, True), ({}, False)):
            with self.subTest(extra=extra):
                (self.rel / "manifest.json").write_text(json.dumps(dict(doc, **extra)) + "\n")
                (self.rel / "manifest.sig").unlink(missing_ok=True)
                sign(self.rel / "manifest.json", self.rel / "manifest.sig")
                code, err = self.cli("--from", str(self.rel))
                self.assertEqual(code, 0, err)
                self.assertEqual(self.listing(), ["hashes-aaaaaaaaaaaaaaaa.khs", "manifest.json", "manifest.sig"])
                self.assertEqual("warning: the snapshot's hashes list was published incomplete" in err, said, err)

    def test_unknown_kind_entry_is_neither_fetched_nor_written(self):
        self.rel.mkdir()
        data = b"ads list\n"
        (self.rel / "ads-aaaaaaaaaaaaaaaa.kfl").write_bytes(data)
        entries = [
            {"id": "ads", "kind": "ads", "file": "ads-aaaaaaaaaaaaaaaa.kfl", "sha256": hashlib.sha256(data).hexdigest(),
             "size": len(data), "sources": [{"name": "T", "url": "https://example.org/a", "license": "MIT"}]},
            # Absent from the release, and with fields no known entry has: it is not even looked for.
            {"id": "ads", "kind": "future", "file": "future-eeeeeeeeeeeeeeee.bin", "sha256": "0" * 64, "size": 5,
             "mirrors": ["https://example.org/f"]},
            {"kind": "later"},
        ]
        (self.rel / "manifest.json").write_text(json.dumps({"format": 1, "generated_at": "2026-12-04T00:00:00Z",
                                                            "lists": entries}, indent=2) + "\n")
        sign(self.rel / "manifest.json", self.rel / "manifest.sig")
        code, err = self.cli("--from", str(self.rel), "--legal-out", str(self.legal))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), ["ads-aaaaaaaaaaaaaaaa.kfl", "manifest.json", "manifest.sig"])
        self.assertEqual(list(self.legal.iterdir()), [])


class LockTests(Base):
    """CRY-004: the bundled snapshot is pinned by android/lists-snapshot.lock."""

    def setUp(self):
        super().setUp()
        self.rel = self.root / "rel"
        make_release(self.rel, LISTS)
        self.lock = self.root / "lists-snapshot.lock"

    def test_matching_lock_is_accepted(self):
        write_lock(self.lock, self.rel / "manifest.json")
        code, err = self.cli("--from", str(self.rel), "--lock", str(self.lock))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *LISTS]))

    def test_newer_manifest_than_the_lock_is_accepted(self):
        # The lock is a floor: a later signed snapshot may be bundled without a new commit.
        write_lock(self.lock, self.rel / "manifest.json")
        make_release(self.rel, LISTS, generated_at="2026-12-05T00:00:00Z")
        code, err = self.cli("--from", str(self.rel), "--lock", str(self.lock))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.listing(), sorted(["manifest.json", "manifest.sig", *LISTS]))

    def test_older_manifest_than_the_lock_writes_nothing(self):
        write_lock(self.lock, self.rel / "manifest.json", generated_at="2026-12-05T00:00:00Z")
        code, err = self.cli("--from", str(self.rel), "--lock", str(self.lock))
        self.assertEqual(code, 1)
        self.assertIn("older than android/lists-snapshot.lock", err)
        self.assertNothingWritten()

    def test_same_generated_at_with_another_sha256_writes_nothing(self):
        write_lock(self.lock, self.rel / "manifest.json")
        make_release(self.rel, {"ads-cccc.kfl": b"another fabricated list\n"})  # same generated_at
        code, err = self.cli("--from", str(self.rel), "--lock", str(self.lock))
        self.assertEqual(code, 1)
        self.assertIn("does not match android/lists-snapshot.lock", err)
        self.assertNothingWritten()

    def test_success_prints_the_bundled_manifest_sha256_and_generated_at(self):
        sha = write_lock(self.lock, self.rel / "manifest.json")
        argv = ["--public", str(Path(TMP.name) / "pub"), "--korin", str(KORIN), "--out", str(self.out),
                "--from", str(self.rel), "--lock", str(self.lock)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fsn.main(argv), 0)
        self.assertEqual(out.getvalue().strip(),
                         "OK lists=2 manifest_sha256=%s generated_at=2026-12-04T00:00:00Z" % sha)

    def test_malformed_lock_is_rejected(self):
        sha = hashlib.sha256((self.rel / "manifest.json").read_bytes()).hexdigest()
        bad = [
            "",
            "manifest_sha256=%s\n" % sha,
            "generated_at=2026-12-04T00:00:00Z\n",
            "manifest_sha256=%s\ngenerated_at=2026-12-04T00:00:00Z\nextra=1\n" % sha,
            "manifest_sha256=%s\nmanifest_sha256=%s\ngenerated_at=2026-12-04T00:00:00Z\n" % (sha, sha),
            "manifest_sha256=%s\ngenerated_at=2026-12-04T00:00:00Z\n" % sha.upper(),
            "manifest_sha256=%s\ngenerated_at=2026-12-04 00:00:00\n" % sha,
            "manifest_sha256 %s\ngenerated_at=2026-12-04T00:00:00Z\n" % sha,
        ]
        for text in bad:
            self.lock.write_text(text)
            code, err = self.cli("--from", str(self.rel), "--lock", str(self.lock))
            self.assertEqual(code, 1, text)
            self.assertIn("lists-snapshot.lock", err, text)
            self.assertNothingWritten()

    def test_missing_lock_file_is_an_error(self):
        code, err = self.cli("--from", str(self.rel), "--lock", str(self.root / "nope.lock"))
        self.assertEqual(code, 1)
        self.assertIn("lists-snapshot.lock", err)
        self.assertNothingWritten()

    def test_manifest_more_than_48_hours_in_the_future_is_rejected(self):
        make_release(self.rel, LISTS, generated_at="2999-01-01T00:00:00Z")
        code, err = self.cli("--from", str(self.rel))
        self.assertEqual(code, 1)
        self.assertIn("future", err)
        self.assertNothingWritten()

    def test_future_manifest_is_rejected_even_if_the_lock_pins_it(self):
        make_release(self.rel, LISTS, generated_at="2999-01-01T00:00:00Z")
        write_lock(self.lock, self.rel / "manifest.json", generated_at="2999-01-01T00:00:00Z")
        code, err = self.cli("--from", str(self.rel), "--lock", str(self.lock))
        self.assertEqual(code, 1)
        self.assertIn("future", err)
        self.assertNothingWritten()

    def test_write_lock_records_the_verified_manifest(self):
        code, err = self.cli("--from", str(self.rel), "--write-lock", str(self.lock))
        self.assertEqual(code, 0, err)
        sha = hashlib.sha256((self.rel / "manifest.json").read_bytes()).hexdigest()
        lines = [l for l in self.lock.read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, ["manifest_sha256=" + sha, "generated_at=2026-12-04T00:00:00Z"])
        # The written lock pins the same snapshot on the next run.
        self.assertEqual(self.cli("--from", str(self.rel), "--lock", str(self.lock))[0], 0)

    def test_write_lock_never_moves_the_floor_back(self):
        newer = self.root / "newer"
        make_release(newer, LISTS, generated_at="2026-12-05T00:00:00Z")
        self.assertEqual(self.cli("--from", str(newer), "--write-lock", str(self.lock))[0], 0)
        before = self.lock.read_text()
        code, err = self.cli("--from", str(self.rel), "--write-lock", str(self.lock))  # 2026-12-04: older
        self.assertEqual(code, 1)
        self.assertIn("older than", err)
        self.assertEqual(self.lock.read_text(), before)
        same_time = self.root / "same"
        make_release(same_time, {"ads-cccc.kfl": b"another fabricated list\n"}, generated_at="2026-12-05T00:00:00Z")
        self.assertEqual(self.cli("--from", str(same_time), "--write-lock", str(self.lock))[0], 1)
        self.assertEqual(self.lock.read_text(), before)
        newest = self.root / "newest"
        make_release(newest, LISTS, generated_at="2026-12-06T00:00:00Z")
        self.assertEqual(self.cli("--from", str(newest), "--write-lock", str(self.lock))[0], 0)
        self.assertIn("generated_at=2026-12-06T00:00:00Z", self.lock.read_text())

    def test_write_lock_writes_nothing_when_verification_fails(self):
        (self.rel / "manifest.sig").write_bytes(b"\0" * 64)
        code, _ = self.cli("--from", str(self.rel), "--write-lock", str(self.lock))
        self.assertEqual(code, 1)
        self.assertFalse(self.lock.exists())

    def test_lock_and_write_lock_are_exclusive(self):
        write_lock(self.lock, self.rel / "manifest.json")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.cli("--from", str(self.rel), "--lock", str(self.lock), "--write-lock", str(self.lock))

    def test_download_older_than_the_lock_writes_nothing(self):
        write_lock(self.lock, self.rel / "manifest.json", generated_at="2026-12-05T00:00:00Z")
        server = HTTPServer(("127.0.0.1", 0), Handler)
        server.files = {"/lists-current/" + p.name: p.read_bytes() for p in self.rel.iterdir()}
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = "http://127.0.0.1:%d/lists-current/" % server.server_port
        code, err = self.cli("--base-url", base, "--lock", str(self.lock))
        self.assertEqual(code, 1)
        self.assertIn("older than", err)
        self.assertNothingWritten()

    def test_repository_lock_file_is_well_formed(self):
        sha, generated_at = fsn.read_lock(ROOT / "android" / "lists-snapshot.lock")
        self.assertRegex(sha, r"^[0-9a-f]{64}$")
        self.assertRegex(generated_at, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


if __name__ == "__main__":
    unittest.main()
