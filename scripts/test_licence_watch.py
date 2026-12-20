#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for licence_watch.py (Plan 5c Task 18). Network: only a local http.server on 127.0.0.1."""
import contextlib
import datetime
import hashlib
import io
import json
import re
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import licence_watch as lw  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TODAY = datetime.date(2026, 12, 20)
LICENCE = b"MIT License\n\nCopyright (c) 2018 Example\n\nPermission is hereby granted...\n"
README = (b"# Indicators\n\nSome text that changes every week: 1234 entries.\n\n## License\n\n"
          b"The content of this repository is licensed under CC-BY-4.0.\n\n## Thanks\n\nPeople.\n")
SECTION = {"start": "## License", "end": "licensed under CC-BY-4.0."}
WORDS_OF_A_REASON = ("licence", "license", "gone", "unverified", "changed", "404", "fingerprint")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        srv = self.server
        srv.hits[self.path] = srv.hits.get(self.path, 0) + 1
        route = srv.routes.get(self.path)
        if route is None:
            self.send_response(404)
            self.end_headers()
            return
        status, body = route
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def row(path, data, extract="whole", approved="2026-01-10"):
    return {"url": "https://lic.test" + path, "extract": extract,
            "sha256": lw.fingerprint(data, extract), "approved": approved,
            "by": "docs/legal/dictamenes/example.md" if approved else lw.PENDING_BY}


class Base(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.routes = {"/a/LICENSE": (200, LICENCE), "/b/README.md": (200, README)}
        self.server.hits = {}
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.server.server_port
        self.sleeps = []
        self.fetch_local = lw.http_fetcher(sleep=self.sleeps.append, allow_insecure_localhost=True)
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.prints = {"a": [row("/a/LICENSE", LICENCE)], "b": [row("/b/README.md", README, SECTION)]}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def fetch(self, url):
        """The https URLs of the prints, served by the local server."""
        return self.fetch_local(url.replace("https://lic.test", self.base))

    def check(self, verified=None, today=TODAY):
        return lw.check(["a", "b"], self.prints, self.fetch, today, verified or {})

    def write_inputs(self, check_json=None):
        (self.dir / "sources.json").write_text(json.dumps({"version": 1, "sources": [{"id": "a"}, {"id": "b"}]}))
        (self.dir / "prints.json").write_text(json.dumps({"version": 1, "sources": self.prints}))
        if check_json is not None:
            (self.dir / "previous.json").write_bytes(check_json)

    def run_main(self, cmd, *extra, today=TODAY):
        args = [cmd, "--sources", str(self.dir / "sources.json"), "--prints", str(self.dir / "prints.json"),
                "--today", today.isoformat()]
        if (self.dir / "previous.json").exists():
            args += ["--previous-check", str(self.dir / "previous.json")]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lw.main(args + list(extra), fetch=self.fetch)
        return code, out.getvalue(), err.getvalue()

    def gate(self, publish="false", holds="", today=TODAY):
        (self.dir / "holds.txt").write_text(holds)
        code, out, err = self.run_main("gate", "--holds-out", str(self.dir / "holds.txt"), "--check-out",
                                       str(self.dir / "licence-check.json"), "--publish", publish, today=today)
        return code, out, err, (self.dir / "holds.txt").read_text()

    def watch(self, today=TODAY):
        code, out, err = self.run_main("watch", "--held-out", str(self.dir / "held.txt"), today=today)
        return code, out, err, (self.dir / "held.txt").read_text() if code != 1 else None


class Fixed(unittest.TestCase):
    def test_hold_after_days_is_14(self):
        self.assertEqual(lw.HOLD_AFTER_DAYS, 14)

    def test_section_extract_ignores_rest_of_readme(self):
        other = README.replace(b"1234 entries", b"98765 entries").replace(b"People.", b"More people.")
        self.assertNotEqual(sha(README), sha(other))
        self.assertEqual(lw.fingerprint(README, SECTION), lw.fingerprint(other, SECTION))
        self.assertEqual(lw.fingerprint(README, SECTION),
                         sha(b"## License\n\nThe content of this repository is licensed under CC-BY-4.0."))
        changed = README.replace(b"CC-BY-4.0.\n\n## Thanks", b"CC-BY-4.0.\nNon-commercial use only.\n## Thanks")
        self.assertEqual(lw.fingerprint(changed, SECTION), lw.fingerprint(README, SECTION))  # after the end marker
        reworded = README.replace(b"content of this", b"code of this")
        self.assertNotEqual(lw.fingerprint(reworded, SECTION), lw.fingerprint(README, SECTION))
        with self.assertRaises(ValueError):
            lw.fingerprint(README.replace(b"## License", b"## Licence"), SECTION)
        with self.assertRaises(ValueError):
            lw.fingerprint(README.replace(b"CC-BY-4.0.", b"CC-BY-SA-4.0."), SECTION)

    def test_every_source_has_a_fingerprint(self):
        prints = lw.load_prints((ROOT / "docs" / "legal" / "huellas-de-licencias.json").read_bytes())
        ids = lw.source_ids((ROOT / "data" / "sources.json").read_bytes())
        self.assertTrue(ids)
        self.assertEqual([i for i in ids if not prints.get(i)], [])
        self.assertEqual(sorted(set(prints) - set(ids)), [], "a fingerprint of a source that is not in sources.json")
        with self.assertRaises(lw.WatchError):
            lw.check(ids + ["new-source"], prints, lambda url: b"", TODAY, {})

    def test_prints_file_is_strict(self):
        good = {"url": "https://x.test/L", "extract": "whole", "sha256": "0" * 64, "approved": None,
                "by": lw.PENDING_BY}
        self.assertEqual(lw.pending(lw.load_prints(json.dumps({"version": 1, "sources": {"a": [good]}}))), ["a"])
        bad = [dict(good, url="http://x.test/L"), dict(good, sha256="0" * 63), dict(good, extract={"start": "x"}),
               dict(good, approved="2026-13-01", by="x"), dict(good, by="someone"),
               dict(good, approved="2026-12-01", by=lw.PENDING_BY), {k: v for k, v in good.items() if k != "by"}]
        for b in bad:
            with self.assertRaises(lw.WatchError, msg=b):
                lw.load_prints(json.dumps({"version": 1, "sources": {"a": [b]}}))
        with self.assertRaises(lw.WatchError):
            lw.load_prints(json.dumps({"version": 1, "sources": {"a": []}}))

    def test_merge_keeps_the_first_reason(self):
        self.assertEqual(lw.merge_holds("x:exclude_unreadable\n", {"x": "licence", "a": "gone"}),
                         "a:gone\nx:exclude_unreadable\n")

    def test_licence_hold_reaches_korin_build(self):
        # The reasons this watch gives are --hold reasons korin accepts, all of the class «permission or decay»
        # (a kind under its floor is withheld, never published short; amendment 67).
        build = (ROOT / "core" / "crates" / "korin-cli" / "src" / "build.rs").read_text(encoding="utf-8")
        accepted = re.search(r"const CLI_HOLD_REASONS: \[&str; \d+\] = \[(.*?)\];", build, re.S).group(1)
        accepted = set(re.findall(r'"([a-z_]+)"', accepted))
        permission = re.search(r'"licence" \| "gone" \| "unverified"[^=]*=> HoldClass::Permission', build)
        self.assertIsNotNone(permission)
        for reason in (lw.REASON_CHANGED, lw.REASON_GONE, lw.REASON_UNVERIFIED):
            self.assertIn(reason, accepted)
            self.assertIn('"%s"' % reason, permission.group(0))
        # lists.yml: the watch adds its holds to the holds file of the fetch before the build, which passes each
        # line to korin as --hold; lists-dry-run.yml copies the same steps.
        for wf in ("lists.yml", "lists-dry-run.yml"):
            text = (ROOT / ".github" / "workflows" / wf).read_text(encoding="utf-8")
            names = re.findall(r"^      - name: (.+)$", text, re.M)
            self.assertLess(names.index("fetch sources"), names.index("licence watch"), wf)
            self.assertLess(names.index("licence watch"), names.index("build lists"), wf)
            self.assertIn('scripts/licence_watch.py gate --sources data/sources.json --prints '
                          'docs/legal/huellas-de-licencias.json', text)
            self.assertIn('--holds-out "$RUNNER_TEMP/holds.txt"', text.split("- name: licence watch")[1]
                          .split("- name: ")[0])
            self.assertIn('while IFS= read -r h; do holds+=(--hold "$h"); done < "$RUNNER_TEMP/holds.txt"', text)
            self.assertNotIn("--details", text)

    def test_issue_names_each_held_source(self):
        with self.assertRaises(lw.WatchError):  # counsel's title is pending: no issue text at all
            lw.issue_text(["a"])
        with mock.patch.object(lw, "ISSUE_TITLE", "TITLE"):
            title, body = lw.issue_text(["b", "a", "b"])
            self.assertEqual(title, "TITLE")
            self.assertEqual(body.splitlines(), ["- " + lw.HOLD_LOG_LINE % "a", "- " + lw.HOLD_LOG_LINE % "b"])
            self.assertEqual(lw.HOLD_LOG_LINE % "a", "source a: not used in this publication (project publication "
                             "rules; not an assessment of the source or its data)")
            for word in WORDS_OF_A_REASON:
                self.assertNotIn(word, body.lower())
            with self.assertRaises(lw.WatchError):
                lw.issue_text(["a b"])

    def test_weekly_workflow_prints_no_reason(self):
        text = (ROOT / ".github" / "workflows" / "licence-watch.yml").read_text(encoding="utf-8")
        self.assertIn("schedule:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("--details", text)
        self.assertNotIn("uses:", text)  # no action at all, so nothing to pin
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        self.assertEqual(text.count("issues: write"), 1)


class LastVerified(unittest.TestCase):
    def doc(self, rows, **kw):
        return json.dumps(dict({"version": 1, "last_verified": rows}, **kw)).encode()

    def test_reads_a_valid_file(self):
        self.assertEqual(lw.last_verified(self.doc({"a": "2026-12-19"}), TODAY), {"a": datetime.date(2026, 12, 19)})
        self.assertEqual(lw.last_verified(lw.check_json_bytes({"a": TODAY}), TODAY), {"a": TODAY})

    def test_invalid_files_verify_nothing(self):
        for raw in (None, b"", b"{", b"\xff", self.doc({"a": "2026-12-19"}, extra=1), self.doc({"a": "19/12/2026"}),
                    self.doc({"a": "2026-02-30"}), self.doc({"A!": "2026-12-19"}), self.doc(["a"]),
                    json.dumps({"version": 2, "last_verified": {}}).encode(), b"x" * (lw.MAX_CHECK_BYTES + 1),
                    self.doc({"a": "2026-12-19", "b": "2026-12-21"})):
            self.assertEqual(lw.last_verified(raw, TODAY), {}, raw)


class Watch(Base):
    def test_unchanged_documents_verify_today(self):
        r = self.check({"a": datetime.date(2026, 1, 1)})
        self.assertEqual((r.held, r.changed, r.missing, r.unreachable), ({}, [], [], []))
        self.assertEqual(r.verified, {"a": TODAY, "b": TODAY})
        self.write_inputs()
        code, out, err, held = self.watch()
        self.assertEqual((code, held), (0, ""))

    def test_changed_licence_turns_red_and_holds_source(self):
        # R-20's self-test: a licence document that changes by one byte holds its source the next day and turns the
        # weekly run red, whatever the previous check said.
        self.server.routes["/a/LICENSE"] = (200, LICENCE.replace(b"hereby", b"not"))
        r = self.check({"a": TODAY - datetime.timedelta(days=1), "b": TODAY})
        self.assertEqual(r.held, {"a": "licence"})
        self.assertEqual([s for s, _ in r.changed], ["a"])
        self.assertEqual(r.verified, {"a": TODAY - datetime.timedelta(days=1), "b": TODAY})
        self.write_inputs(lw.check_json_bytes({"a": TODAY, "b": TODAY}))
        code, out, err, held = self.watch()
        self.assertEqual((code, held), (2, "a\n"))
        code, out, err, holds = self.gate(holds="x:stale\n")
        self.assertEqual((code, holds), (0, "a:licence\nx:stale\n"))
        # The hold ends with counsel's approval of the new fingerprint in a commit.
        self.prints["a"] = [row("/a/LICENSE", LICENCE.replace(b"hereby", b"not"), approved="2026-12-20")]
        self.assertEqual(self.check().held, {})

    def test_vanished_section_is_a_change(self):
        self.server.routes["/b/README.md"] = (200, README.replace(b"## License", b"## Terms"))
        self.assertEqual(self.check({"a": TODAY, "b": TODAY}).held, {"b": "licence"})

    def test_gone_document_is_a_change(self):
        for status in (404, 410):
            self.server.routes["/a/LICENSE"] = (status, b"")
            self.server.hits.clear()
            r = self.check({"a": TODAY, "b": TODAY})
            self.assertEqual(r.held, {"a": "gone"})
            self.assertEqual([s for s, _ in r.missing], ["a"])
            self.assertEqual(self.server.hits["/a/LICENSE"], 1)  # not retried
        self.write_inputs(lw.check_json_bytes({"a": TODAY, "b": TODAY}))
        self.assertEqual(self.watch()[0], 2)

    def test_network_failure_within_days_is_a_warning(self):
        self.server.routes["/a/LICENSE"] = (503, b"")
        last = TODAY - datetime.timedelta(days=lw.HOLD_AFTER_DAYS)
        r = self.check({"a": last, "b": TODAY})
        self.assertEqual(r.held, {})
        self.assertEqual([s for s, _ in r.unreachable], ["a"])
        self.assertEqual(self.server.hits["/a/LICENSE"], lw.ATTEMPTS)
        self.assertEqual(self.sleeps, [1, 2])
        self.assertEqual(r.verified["a"], last)  # a failure never moves the last good check
        self.write_inputs(lw.check_json_bytes({"a": last, "b": TODAY}))
        code, out, err, held = self.watch()
        self.assertEqual((code, held), (0, ""))
        code, out, err, holds = self.gate()
        self.assertEqual((code, holds), (0, ""))
        self.assertEqual(lw.last_verified((self.dir / "licence-check.json").read_bytes(), TODAY),
                         {"a": last, "b": TODAY})

    def test_network_failure_after_days_holds_until_reviewed(self):
        self.server.routes["/a/LICENSE"] = (503, b"")
        last = TODAY - datetime.timedelta(days=lw.HOLD_AFTER_DAYS + 1)
        self.assertEqual(self.check({"a": last, "b": TODAY}).held, {"a": "unverified"})
        self.write_inputs(lw.check_json_bytes({"a": last, "b": TODAY}))
        code, out, err, held = self.watch()
        self.assertEqual((code, held), (2, "a\n"))
        self.assertEqual(self.gate()[3], "a:unverified\n")
        # Still unreachable a week later: still held (no hold expires on its own).
        later = TODAY + datetime.timedelta(days=7)
        self.assertEqual(self.check({"a": last, "b": TODAY}, today=later).held, {"a": "unverified"})
        # Counsel's review in a commit (a newer approval of its fingerprint) ends it ...
        self.prints["a"][0]["approved"] = TODAY.isoformat()
        self.assertEqual(self.check({"a": last, "b": TODAY}).held, {})
        # ... an approval dated after today does not.
        self.prints["a"][0]["approved"] = (TODAY + datetime.timedelta(days=1)).isoformat()
        self.assertEqual(self.check({"a": last, "b": TODAY}).held, {"a": "unverified"})
        # So does a good check.
        self.server.routes["/a/LICENSE"] = (200, LICENCE)
        r = self.check({"a": last, "b": TODAY})
        self.assertEqual((r.held, r.verified["a"]), ({}, TODAY))

    def never_verified(self, check_json):
        self.server.routes["/a/LICENSE"] = (503, b"")
        self.write_inputs(check_json)
        code, out, err, holds = self.gate()
        self.assertEqual((code, holds), (0, "a:unverified\n"))
        self.assertEqual(lw.last_verified((self.dir / "licence-check.json").read_bytes(), TODAY), {"b": TODAY})

    def test_missing_licence_check_counts_as_never_verified(self):
        self.never_verified(None)

    def test_unreadable_licence_check_counts_as_never_verified(self):
        self.never_verified(b"{not json")
        self.never_verified(json.dumps({"version": 1, "last_verified": {"a": "yesterday"}}).encode())

    def test_future_dated_licence_check_counts_as_never_verified(self):
        self.never_verified(lw.check_json_bytes({"a": TODAY, "b": TODAY + datetime.timedelta(days=1)}))

    def test_publishing_run_needs_every_fingerprint_approved(self):
        self.prints["b"][0].update(approved=None, by=lw.PENDING_BY)
        self.write_inputs()
        self.assertEqual(self.gate(publish="false")[0], 0)
        code, out, err, holds = self.gate(publish="true")
        self.assertEqual(code, 1)
        self.assertIn("not approved", err)
        self.assertFalse((self.dir / "licence-check.json").exists() and holds)

    def test_ci_output_names_no_source_nor_reason(self):
        self.server.routes["/a/LICENSE"] = (404, b"")
        self.server.routes["/b/README.md"] = (200, README.replace(b"CC-BY-4.0.", b"CC-BY-NC-4.0."))
        self.prints = {"source-alpha": self.prints["a"], "source-beta": self.prints["b"]}
        (self.dir / "sources.json").write_text(json.dumps({"version": 1, "sources": [{"id": "source-alpha"},
                                                                                      {"id": "source-beta"}]}))
        (self.dir / "prints.json").write_text(json.dumps({"version": 1, "sources": self.prints}))
        for code, out, err in (self.gate()[:3], self.watch()[:3]):
            self.assertIn(code, (0, 2))
            for text in (out, err):
                self.assertNotIn("source-", text)
                for word in ("gone", "unverified", "changed", "404"):
                    self.assertNotIn(word, text)
        self.assertEqual((self.dir / "held.txt").read_text(), "source-alpha\nsource-beta\n")

    def test_bad_prints_file_fails_the_gate(self):
        self.write_inputs()
        (self.dir / "prints.json").write_text("{}")
        self.assertEqual(self.gate()[0], 1)


if __name__ == "__main__":
    unittest.main()
