#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for release_gate.py. Network: only a local http.server on 127.0.0.1."""
import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_gate as rg  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SHA = "a" * 64
REPO = "o/r"
TOKEN = "ghp_SENTINEL-GATE-1234"
MAIN_SHA = "c" * 64


def gate_text(items):
    out = ["# comment"]
    for it in items:
        out.append("[[item]]")
        for k, v in it.items():
            out.append("%s = %s" % (k, json.dumps(v)))
    return "\n".join(out) + "\n"


def all_closed():
    return [{"id": i, "what": "w", "closed": True, "evidence": "commit x"} for i in rg.REQUIRED_IDS]


NS = "https://schema.gradle.org/dependency-verification"


def metadata(signatures="<verify-signatures>true</verify-signatures>", extra=""):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<verification-metadata xmlns="%s">\n   <configuration>\n'
            '      <verify-metadata>true</verify-metadata>\n      %s\n   </configuration>\n%s'
            '   <components/>\n</verification-metadata>\n' % (NS, signatures, extra))


GOOD_METADATA = metadata()


def run(conclusion="success", status="completed", event="push", branch="main", head_repo=REPO):
    return {"conclusion": conclusion, "status": status, "head_sha": SHA, "event": event, "html_url": "u",
            "head_branch": branch, "head_repository": {"full_name": head_repo}}


class FakeApi:
    def __init__(self, compare="behind", runs=None, fail=None, main_ref=None):
        self.compare = compare
        self.main_ref = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": MAIN_SHA}} \
            if main_ref is None else main_ref
        self.runs = runs if runs is not None else {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
        self.fail = fail or set()
        self.paths = []

    def get(self, path):
        self.paths.append(path)
        for f in self.fail:
            if f in path:
                raise rg.GateError("GET %s: HTTP status 500" % path)
        if path == "/git/ref/heads/main":
            return self.main_ref
        if "/compare/" in path:
            return {"status": self.compare}
        for w, runs in self.runs.items():
            if "/actions/workflows/%s/runs" % w in path:
                return {"total_count": len(runs), "workflow_runs": runs}
        raise rg.GateError("unexpected path " + path)


class GateFileTest(unittest.TestCase):
    def test_all_required_closed_passes(self):
        self.assertEqual(rg.check_gate(rg.parse_gate(gate_text(all_closed()))), [])

    def test_open_item_fails(self):
        items = all_closed()
        items[0]["closed"] = False
        errors = rg.check_gate(rg.parse_gate(gate_text(items)))
        self.assertTrue(any(items[0]["id"] in e for e in errors), errors)

    def test_missing_required_item_fails(self):
        items = all_closed()[1:]
        errors = rg.check_gate(rg.parse_gate(gate_text(items)))
        self.assertTrue(any(rg.REQUIRED_IDS[0] in e for e in errors), errors)

    def test_closed_without_evidence_fails(self):
        items = all_closed()
        items[1]["evidence"] = " "
        self.assertTrue(rg.check_gate(rg.parse_gate(gate_text(items))))

    def test_closed_must_be_boolean_true(self):
        items = all_closed()
        items[2]["closed"] = "true"
        self.assertTrue(rg.check_gate(rg.parse_gate(gate_text(items))))

    def test_duplicate_id_fails(self):
        items = all_closed() + [dict(all_closed()[0])]
        self.assertTrue(any("duplicate" in e for e in rg.check_gate(rg.parse_gate(gate_text(items)))))

    def test_extra_open_item_fails(self):
        items = all_closed() + [{"id": "NEW-1", "what": "w", "closed": False, "evidence": ""}]
        self.assertTrue(any("NEW-1" in e for e in rg.check_gate(rg.parse_gate(gate_text(items)))))

    def test_empty_or_malformed_gate_fails(self):
        self.assertTrue(rg.check_gate(rg.parse_gate("")))
        with self.assertRaises(rg.GateError):
            rg.parse_gate("[[item]\n")
        with self.assertRaises(rg.GateError):
            rg.parse_gate("item = 3\n")

    def test_repository_gate_file_lists_every_required_id(self):
        items = rg.parse_gate((ROOT / rg.DEFAULT_GATE).read_text(encoding="utf-8"))
        ids = [it["id"] for it in items]
        for required in rg.REQUIRED_IDS:
            self.assertIn(required, ids)
        for it in items:
            self.assertIsInstance(it.get("closed"), bool, it["id"])
            self.assertTrue(it.get("what"), it["id"])

    def test_required_ids_cover_the_audit_and_pendientes(self):
        for required in ("DEP-001", "CRY-002", "FINAL3-M6", "PLAN4-I6"):
            self.assertIn(required, rg.REQUIRED_IDS)


class MetadataTest(unittest.TestCase):
    def test_true_passes(self):
        self.assertEqual(rg.check_verification_metadata(GOOD_METADATA), [])

    def test_false_fails(self):
        self.assertTrue(rg.check_verification_metadata(metadata("<verify-signatures>false</verify-signatures>")))

    def test_absent_or_twice_fails(self):
        self.assertTrue(rg.check_verification_metadata(metadata("")))
        self.assertTrue(rg.check_verification_metadata(
            metadata("<verify-signatures>true</verify-signatures><verify-signatures>false</verify-signatures>")))

    def test_comment_or_misplaced_element_does_not_count(self):
        # Review m2: only configuration/verify-signatures of the parsed document counts.
        self.assertTrue(rg.check_verification_metadata(metadata("<!-- <verify-signatures>true</verify-signatures> -->")))
        self.assertTrue(rg.check_verification_metadata(
            metadata("", extra="   <components><verify-signatures>true</verify-signatures></components>\n")))

    def test_malformed_or_foreign_xml_fails(self):
        for text in ("<configuration><verify-signatures>true</verify-signatures>", "not xml", "",
                     "<other><configuration><verify-signatures>true</verify-signatures></configuration></other>"):
            self.assertTrue(rg.check_verification_metadata(text), text)

    def test_repository_metadata_is_checked(self):
        # Today verify-signatures is false (DEP-001): the gate must say so.
        text = (ROOT / rg.DEFAULT_METADATA).read_text(encoding="utf-8")
        if "<verify-signatures>false</verify-signatures>" in text:
            self.assertTrue(rg.check_verification_metadata(text))


class AncestryTest(unittest.TestCase):
    def test_behind_and_identical_pass(self):
        for status in ("behind", "identical"):
            self.assertEqual(rg.check_ancestry(FakeApi(compare=status), SHA), [])

    def test_ahead_and_diverged_fail(self):
        for status in ("ahead", "diverged", None, 3):
            self.assertTrue(rg.check_ancestry(FakeApi(compare=status), SHA), status)

    def test_api_error_fails(self):
        self.assertTrue(rg.check_ancestry(FakeApi(fail={"/compare/"}), SHA))

    def test_compare_is_against_main_resolved_to_a_sha(self):
        # Review m1: a tag called `main` must not make the base ambiguous; main is resolved to a SHA first.
        api = FakeApi()
        self.assertEqual(rg.check_ancestry(api, SHA), [])
        self.assertEqual(api.paths[0], "/git/ref/heads/main")
        self.assertEqual(api.paths[1], "/compare/%s...%s" % (MAIN_SHA, SHA))

    def test_unusable_main_ref_fails(self):
        for ref in ({"object": {"type": "commit", "sha": "main"}}, {"object": {"type": "tag", "sha": MAIN_SHA}},
                    {"object": {"type": "commit", "sha": "C" * 64}}, {"object": None}, [], {}):
            api = FakeApi(main_ref=ref)
            self.assertTrue(rg.check_ancestry(api, SHA), ref)
            self.assertFalse(any("/compare/" in p for p in api.paths), ref)
        self.assertTrue(rg.check_ancestry(FakeApi(fail={"/git/ref/"}), SHA))


class CiTest(unittest.TestCase):
    def test_success_on_every_workflow_passes(self):
        self.assertEqual(rg.check_ci(FakeApi(), REPO, SHA), [])

    def test_query_names_the_exact_sha(self):
        api = FakeApi()
        rg.check_ci(api, REPO, SHA)
        self.assertTrue(all("head_sha=%s" % SHA in p for p in api.paths))

    def test_no_run_fails(self):
        runs = {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
        runs["core.yml"] = []
        errors = rg.check_ci(FakeApi(runs=runs), REPO, SHA)
        self.assertTrue(any("core.yml" in e for e in errors), errors)

    def test_only_in_progress_fails(self):
        runs = {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
        runs["android.yml"] = [run(conclusion=None, status="in_progress")]
        self.assertTrue(rg.check_ci(FakeApi(runs=runs), REPO, SHA))

    def test_a_failed_run_fails_even_beside_a_success(self):
        for bad in ("failure", "timed_out", "startup_failure", "action_required", "neutral", "stale", None):
            runs = {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
            runs["android.yml"] = [run(), run(conclusion=bad)]
            self.assertTrue(rg.check_ci(FakeApi(runs=runs), REPO, SHA), bad)

    def test_cancelled_and_skipped_runs_beside_a_success_pass(self):
        runs = {w: [run(), run(conclusion="cancelled"), run(conclusion="skipped")] for w in rg.REQUIRED_WORKFLOWS}
        self.assertEqual(rg.check_ci(FakeApi(runs=runs), REPO, SHA), [])

    def test_run_for_another_sha_is_ignored(self):
        other = run()
        other["head_sha"] = "b" * 64
        runs = {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
        runs["core.yml"] = [other]
        self.assertTrue(rg.check_ci(FakeApi(runs=runs), REPO, SHA))

    def test_in_progress_run_beside_a_success_fails(self):
        # Review I-1: a run still going (e.g. the one a tag push started) is not evidence of anything yet.
        for status in ("in_progress", "queued", "waiting", "requested", "pending", None):
            runs = {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
            runs["core.yml"] = [run(), run(conclusion=None, status=status)]
            self.assertTrue(rg.check_ci(FakeApi(runs=runs), REPO, SHA), status)

    def test_query_does_not_filter_on_completed(self):
        api = FakeApi()
        rg.check_ci(api, REPO, SHA)
        self.assertTrue(all("status=" not in p for p in api.paths), api.paths)

    def test_only_a_push_to_main_of_this_repository_is_evidence(self):
        for bad in (run(event="pull_request"), run(event="workflow_dispatch"), run(event="schedule"),
                    run(branch="feature"), run(branch="v1.0.0"), run(head_repo="fork/r"), run(head_repo=None)):
            runs = {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
            runs["android.yml"] = [bad]
            self.assertTrue(rg.check_ci(FakeApi(runs=runs), REPO, SHA), bad)

    def test_missing_head_repository_is_not_evidence(self):
        r = run()
        del r["head_repository"]
        runs = {w: [run()] for w in rg.REQUIRED_WORKFLOWS}
        runs["android.yml"] = [r]
        self.assertTrue(rg.check_ci(FakeApi(runs=runs), REPO, SHA))

    def test_pull_request_success_beside_a_main_push_success_passes(self):
        runs = {w: [run(), run(event="pull_request", branch="feature")] for w in rg.REQUIRED_WORKFLOWS}
        self.assertEqual(rg.check_ci(FakeApi(runs=runs), REPO, SHA), [])

    def test_main_push_success_plus_cancelled_passes(self):
        runs = {w: [run(), run(conclusion="cancelled")] for w in rg.REQUIRED_WORKFLOWS}
        self.assertEqual(rg.check_ci(FakeApi(runs=runs), REPO, SHA), [])

    def test_truncated_listing_fails(self):
        class Truncated(FakeApi):
            def get(self, path):
                doc = super().get(path)
                doc["total_count"] = 1000
                return doc
        self.assertTrue(rg.check_ci(Truncated(), REPO, SHA))

    def test_malformed_response_fails(self):
        class Bad(FakeApi):
            def get(self, path):
                return {"workflow_runs": "x"}
        self.assertTrue(rg.check_ci(Bad(), REPO, SHA))

    def test_api_error_fails(self):
        self.assertTrue(rg.check_ci(FakeApi(fail={"android.yml"}), REPO, SHA))


class MainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.gate = d / "gate.toml"
        self.gate.write_text(gate_text(all_closed()), encoding="utf-8")
        self.meta = d / "meta.xml"
        self.meta.write_text(metadata().replace(
            "<components/>", '<components><component group="g" name="n" version="1"><artifact name="a"><sha256 value="%s"/>'
            "</artifact></component></components>" % ("1" * 64)), encoding="utf-8")
        self.rows = d / "signatures.txt"
        self.rows.write_text("", encoding="utf-8")
        self.keys = d / "keys.toml"
        self.keys.write_text('key = []\n[[exception]]\ncomponent = "g:n:1"\nwhy = "w"\nfiles = {a = "%s"}\n' % ("1" * 64),
                             encoding="utf-8")

    def main(self, argv, api=None, environ=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rg.main(argv, api=api, environ=environ if environ is not None else {"GITHUB_TOKEN": TOKEN})
        return code, out.getvalue() + err.getvalue()

    def args(self, sha=SHA):
        return ["--repo", REPO, "--sha", sha, "--gate", str(self.gate), "--metadata", str(self.meta),
                "--signatures", str(self.rows), "--signing-keys", str(self.keys)]

    def test_all_good_exits_0(self):
        code, out = self.main(self.args(), api=FakeApi())
        self.assertEqual(code, 0, out)

    def test_any_failure_exits_1_and_reports_all(self):
        self.meta.write_text("<verify-signatures>false</verify-signatures>", encoding="utf-8")
        code, out = self.main(self.args(), api=FakeApi(compare="ahead"))
        self.assertEqual(code, 1)
        self.assertIn("verify-signatures", out)
        self.assertIn("main", out)

    def test_a_dependency_whose_signature_was_not_checked_exits_1(self):
        good = self.keys.read_text(encoding="utf-8")
        for path, text in ((self.keys, good.replace("1" * 64, "2" * 64)), (self.keys, "x"), (self.rows, "x"), (self.rows, None)):
            self.keys.write_text(good, encoding="utf-8")
            path.write_text(text, encoding="utf-8") if text is not None else path.unlink()
            code, out = self.main(self.args(), api=FakeApi())
            self.assertEqual(1, code)
            self.assertIn("signatures", out)

    def test_the_gate_looks_at_the_files_of_the_repository(self):
        code, out = self.main(self.args()[:-4], api=FakeApi())
        self.assertEqual(1, code, "the metadata of this test are not those of the repository")
        self.assertIn("signatures", out)

    def test_bad_sha_or_repo_exits_1(self):
        self.assertEqual(self.main(self.args(sha="xyz"), api=FakeApi())[0], 1)
        args = self.args()
        args[1] = "bad repo"
        self.assertEqual(self.main(args, api=FakeApi())[0], 1)

    def test_missing_token_exits_1(self):
        self.assertEqual(self.main(self.args(), environ={})[0], 1)

    def test_missing_gate_file_exits_1(self):
        self.gate.unlink()
        self.assertEqual(self.main(self.args(), api=FakeApi())[0], 1)

    def test_token_never_printed(self):
        code, out = self.main(self.args(), api=FakeApi(fail={"/compare/"}))
        self.assertEqual(code, 1)
        self.assertNotIn(TOKEN, out)


class _Handler(BaseHTTPRequestHandler):
    responses = {}

    def do_GET(self):  # noqa: N802
        status, body = self.responses.get(self.path.split("?")[0], (404, b""))
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HttpClientTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.api = rg.HttpApi(TOKEN, REPO, api_base="http://127.0.0.1:%d" % self.server.server_port)

    def test_ok_json(self):
        _Handler.responses = {"/repos/o/r/x": (200, b'{"a": 1}')}
        self.assertEqual(self.api.get("/x"), {"a": 1})

    def test_error_status_and_bad_json_raise(self):
        _Handler.responses = {"/repos/o/r/e": (500, b"{}"), "/repos/o/r/n": (404, b"{}"),
                              "/repos/o/r/j": (200, b"not json")}
        for p in ("/e", "/n", "/j"):
            with self.assertRaises(rg.GateError) as cm:
                self.api.get(p)
            self.assertNotIn(TOKEN, str(cm.exception))


if __name__ == "__main__":
    unittest.main()
