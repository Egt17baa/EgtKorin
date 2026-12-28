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
import urllib.error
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
CACHE_RESTORE = "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0"
CACHE_SAVE = "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0"
STATE_KEY = "licence-state-"
# Counsel's approval of the initial fingerprints (lote 5c final, point 1).
APPROVED_BY = "counsel, lote 5c final (2026-12-20), punto 1"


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
        if self.path == srv.cut:
            # Half of the document, and the connection is closed.
            self.close_connection = True
            half = body[:len(body) // 2]
            if srv.cut_chunked:
                self.send_header("Transfer-Encoding", "chunked")
                half = b"%x\r\n%s\r\n" % (len(half), half)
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
        self.server.cut = None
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

    def check(self, verified=(), today=TODAY):
        """`verified`: the state (id -> date); None for no valid state; omitted, a valid empty state."""
        return lw.check(["a", "b"], self.prints, self.fetch, today, {} if verified == () else verified)

    def write_inputs(self, check_json=None):
        (self.dir / "sources.json").write_text(json.dumps({"version": 1, "sources": [{"id": "a"}, {"id": "b"}]}))
        (self.dir / "prints.json").write_text(json.dumps({"version": 1, "sources": self.prints}))
        if check_json is not None:
            (self.dir / "previous.json").write_bytes(check_json)

    def run_main(self, cmd, *extra, today=TODAY):
        args = [cmd, "--sources", str(self.dir / "sources.json"), "--prints", str(self.dir / "prints.json"),
                "--today", today.isoformat(), "--check-out", str(self.dir / "state" / "licence-check.json"),
                "--summary", str(self.dir / "summary.md")]
        if (self.dir / "previous.json").exists():
            args += ["--previous-check", str(self.dir / "previous.json")]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = lw.main(args + list(extra), fetch=self.fetch)
        return code, out.getvalue(), err.getvalue()

    def gate(self, publish="false", holds="", today=TODAY):
        (self.dir / "holds.txt").write_text(holds)
        code, out, err = self.run_main("gate", "--holds-out", str(self.dir / "holds.txt"), "--publish", publish,
                                       today=today)
        return code, out, err, (self.dir / "holds.txt").read_text()

    def watch(self, today=TODAY):
        return self.run_main("watch", today=today)

    def state(self):
        """The state the last run wrote (for the cache), read as the next run reads it."""
        path = self.dir / "state" / "licence-check.json"
        return lw.last_verified(path.read_bytes(), TODAY) if path.exists() else "absent"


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

    def test_crux_licence_unverifiable_fails_closed(self):
        # Plan 5c Task FP-2 Step 6 (fuentes-de-datos.md §10.2, condition 7; second opinion §2.4.7): the licence line
        # of Google's methodology page is watched like every source. Unreachable for more than 14 days (or with no
        # state), changed or gone, the popularity source is held; korin refuses a hold on it
        # (`popularity_unusable held`; cli.rs crux_licence_unverifiable_fails_closed), so the build fails and nothing
        # is published: rule 5 is never left out.
        prints = lw.load_prints((ROOT / "docs" / "legal" / "huellas-de-licencias.json").read_bytes())
        rows = prints["crux-top-1m"]
        self.assertEqual([(r["url"], r["extract"], r["approved"], r["by"]) for r in rows],
                         [("https://developer.chrome.com/docs/crux/methodology",
                           {"start": "CrUX datasets by Google are licensed under", "end": "</p>"}, "2026-12-20", APPROVED_BY)])
        page = (b'<h2 id="license">License</h2>\n\n<p>CrUX datasets by Google are licensed under a <a href="https://'
                b'creativecommons.org/licenses/by/4.0/">Creative Commons Attribution 4.0 International License</a>.</p>'
                b'\n<p>Except as otherwise noted</p>')
        self.assertEqual(lw.fingerprint(page, rows[0]["extract"]), rows[0]["sha256"])

        def unreachable(url):
            raise lw.Unreachable()
        # The approval of 2026-12-20 is newer than these last good checks and would count as one (module docstring);
        # dated before them, the days of grace are those of the last good check alone.
        sub = {"crux-top-1m": [dict(r, approved="2026-11-01") for r in rows]}
        day = datetime.timedelta(days=1)
        for state, held in (({"crux-top-1m": TODAY - 14 * day}, {}),
                            ({"crux-top-1m": TODAY - 15 * day}, {"crux-top-1m": lw.REASON_UNVERIFIED}),
                            ({}, {"crux-top-1m": lw.REASON_UNVERIFIED}), (None, {"crux-top-1m": lw.REASON_UNVERIFIED})):
            self.assertEqual(lw.check(["crux-top-1m"], sub, unreachable, TODAY, state).held, held, state)
        self.assertEqual(lw.check(["crux-top-1m"], sub, lambda url: page.replace(b"4.0 International", b"4.0 NC"),
                                  TODAY, {}).held, {"crux-top-1m": lw.REASON_CHANGED})
        self.assertEqual(lw.merge_holds("", {"crux-top-1m": "unverified"}), "crux-top-1m:unverified\n")
        build = (ROOT / "core" / "crates" / "korin-cli" / "src" / "build.rs").read_text(encoding="utf-8")
        self.assertRegex(build, r'(?s)s\.role == Role::Popularity\)\s*\}\) \{\s*return Err\(popularity_unusable\(\s*"held"')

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

    def test_issue_names_no_source(self):
        # The weekly issue names no source (no id, no count, no reason); the details are only in a
        # local run with --details.
        with mock.patch.object(lw, "ISSUE_TITLE", None):  # a pending title: no issue text at all
            with self.assertRaises(lw.WatchError):
                lw.issue_text()
        # Counsel's texts (lote 5c final, points 2.1 and 2.2): no colon nor quotes in the title (exact in:title search).
        self.assertEqual(lw.ISSUE_TITLE, "Data sources check needs review")
        self.assertEqual(lw.ISSUE_BODY, "The scheduled check of the data sources needs a review by the maintainers. "
                         "This issue names no source and gives no reason, and it is not an assessment of any source, "
                         "of its maintainers or of its data. The details are not published: they are only shown by a "
                         "local run (see README.md).\n")
        title, body = lw.issue_text()
        self.assertEqual(title, lw.ISSUE_TITLE)
        self.assertEqual(body, lw.ISSUE_BODY)
        self.assertIn("local run", body)
        self.assertIsNone(re.search(r"\d", body))
        ids = lw.source_ids((ROOT / "data" / "sources.json").read_bytes())
        for sid in ids:
            self.assertNotIn(sid, body)
        for word in WORDS_OF_A_REASON:
            self.assertNotIn(word, body.lower())

    def test_weekly_workflow_prints_no_reason(self):
        text = (ROOT / ".github" / "workflows" / "licence-watch.yml").read_text(encoding="utf-8")
        self.assertIn("schedule:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("--details", text)
        self.assertNotIn("--held", text)  # no file of held ids any more
        # The cache's actions only, pinned by the SHA of android.yml.
        self.assertEqual(sorted(re.findall(r"uses: (.+)", text)), [CACHE_RESTORE, CACHE_SAVE])
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        self.assertEqual(text.count("issues: write"), 1)
        # m-4: the red summary points at what exists (a local run), not at an issue that may not.
        self.assertNotIn("see the open issue", text)

    def test_state_is_never_published(self):
        # licence-check.json is not a release file; every checking run restores it from the cache
        # and saves it back, with a new key per run and a restore by prefix.
        publish = (ROOT / "scripts" / "publish_lists.py").read_text(encoding="utf-8")
        self.assertNotIn("licence-check", publish)
        for wf in ("lists.yml", "lists-dry-run.yml", "licence-watch.yml"):
            text = (ROOT / ".github" / "workflows" / wf).read_text(encoding="utf-8")
            self.assertNotIn("licence-check.json -p", text)
            self.assertNotIn("-p licence-check.json", text)
            self.assertNotIn('"$out/licence-check.json"', text)
            self.assertNotIn("licence-check\\.json", text)  # in no regex of the files to publish
            self.assertNotIn("PREVIOUS_LICENCE_CHECK", text)
        for wf in ("lists.yml", "licence-watch.yml"):
            text = (ROOT / ".github" / "workflows" / wf).read_text(encoding="utf-8")
            names = re.findall(r"^      - name: (.+)$", text, re.M)
            self.assertLess(names.index("restore licence state"), names.index("licence watch"), wf)
            self.assertLess(names.index("licence watch"), names.index("save licence state"), wf)
            self.assertEqual(text.count("uses: " + CACHE_RESTORE), 1, wf)
            self.assertEqual(text.count("uses: " + CACHE_SAVE), 1, wf)
            self.assertEqual(text.count("          path: ~/licence-state\n"), 2, wf)
            self.assertEqual(text.count("          key: licence-state-${{ github.run_id }}-${{ github.run_attempt }}\n"),
                             2, wf)
            self.assertEqual(text.count("          restore-keys: licence-state-\n"), 1, wf)
            self.assertIn('--previous-check "$HOME/licence-state/licence-check.json" '
                          '--check-out "$HOME/licence-state/licence-check.json"', text)

    def test_only_default_branch_runs_write_the_state(self):
        # Only the default branch's runs save the key, and no pull_request run restores or
        # saves it.
        workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertTrue(workflows)
        writers = []
        for wf in workflows:
            text = wf.read_text(encoding="utf-8")
            on = text[text.index("\non:"):]
            on = on[:re.search(r"\n\S", on[1:]).start() + 1]
            if "pull_request" in on:
                self.assertNotIn(STATE_KEY, text, wf.name)
                self.assertNotIn("licence-state", text, wf.name)
            steps = re.split(r"\n(?=      - )", text)
            for step in steps:
                if STATE_KEY not in step and "licence-state" not in step:
                    continue
                if "actions/cache/save@" in step:
                    writers.append(wf.name)
                    cond = re.search(r"(?m)^        if: (.+)$", step)
                    self.assertIsNotNone(cond, wf.name)
                    self.assertIn("github.ref == 'refs/heads/main'", cond.group(1), wf.name)
                elif re.search(r"uses: actions/cache(/restore)?@", step):
                    self.assertIn("actions/cache/restore@", step, wf.name)  # never the restore-and-save action
                    self.assertNotIn("save-always", step)
        self.assertEqual(sorted(writers), ["licence-watch.yml", "lists.yml"])
        # The parser sees a pull_request trigger (android.yml has one).
        self.assertIn("pull_request", (ROOT / ".github" / "workflows" / "android.yml").read_text(encoding="utf-8"))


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
            self.assertIsNone(lw.last_verified(raw, TODAY), raw)
        # A valid state that names no source is a state (approvals then count), unlike no state at all.
        self.assertEqual(lw.last_verified(self.doc({}), TODAY), {})


class Watch(Base):
    def test_unchanged_documents_verify_today(self):
        r = self.check({"a": datetime.date(2026, 1, 1)})
        self.assertEqual((r.held, r.changed, r.missing, r.unreachable), ({}, [], [], []))
        self.assertEqual(r.verified, {"a": TODAY, "b": TODAY})
        self.write_inputs()
        code, out, err = self.watch()
        self.assertEqual(code, 0)
        self.assertNotIn("::warning::", out)

    def test_changed_licence_turns_red_and_holds_source(self):
        # The self-test: a licence document that changes by one byte holds its source the next day and turns the
        # weekly run red, whatever the previous check said.
        self.server.routes["/a/LICENSE"] = (200, LICENCE.replace(b"hereby", b"not"))
        r = self.check({"a": TODAY - datetime.timedelta(days=1), "b": TODAY})
        self.assertEqual(r.held, {"a": "licence"})
        self.assertEqual([s for s, _ in r.changed], ["a"])
        self.assertEqual(r.verified, {"a": TODAY - datetime.timedelta(days=1), "b": TODAY})
        self.write_inputs(lw.check_json_bytes({"a": TODAY, "b": TODAY}))
        self.assertEqual(self.watch()[0], 2)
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
        # I-1: green, with a warning of totals only (no id, no reason) in the log and the summary.
        warning = ("::warning::1 licence document(s) could not be fetched; a source is held after 14 days without "
                   "a good check")
        for code, out, err in (self.watch(), self.gate()[:3]):
            self.assertEqual(code, 0)
            # Nothing else: totals and the warning (no id, no URL, no reason).
            self.assertEqual(out.splitlines(), ["licence watch: 2 documents checked for 2 sources",
                                                "licence watch: 0 sources never checked before this run", warning])
            self.assertEqual(err, "")
        self.assertEqual(self.gate()[3], "")
        summary = (self.dir / "summary.md").read_text()
        self.assertIn("- " + warning.replace("::warning::", "") + "\n", summary)
        self.assertNotIn("::", summary)
        self.assertEqual(self.state(), {"a": last, "b": TODAY})
        # No warning for a document of a held source: it is not «within the days».
        self.write_inputs(lw.check_json_bytes({"a": last - datetime.timedelta(days=1), "b": TODAY}))
        code, out, err = self.watch()
        self.assertEqual(code, 2)
        self.assertNotIn("::warning::", out)

    def test_network_failure_after_days_holds_until_reviewed(self):
        self.server.routes["/a/LICENSE"] = (503, b"")
        last = TODAY - datetime.timedelta(days=lw.HOLD_AFTER_DAYS + 1)
        self.assertEqual(self.check({"a": last, "b": TODAY}).held, {"a": "unverified"})
        self.write_inputs(lw.check_json_bytes({"a": last, "b": TODAY}))
        self.assertEqual(self.watch()[0], 2)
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
        self.assertIn("licence watch: 2 sources never checked before this run", out.splitlines())
        self.assertEqual(self.state(), {"b": TODAY})
        self.assertEqual(self.watch()[0], 2)

    def test_lost_state_and_failed_check_holds_today(self):
        # No state (a cache miss) is never read as good: no days of grace, so a check that
        # fails after its three attempts holds the source that very day, however recent its last real check was.
        self.server.routes["/a/LICENSE"] = (503, b"")
        self.assertEqual(self.check(None).held, {"a": "unverified"})
        self.assertEqual(self.check({"a": TODAY - datetime.timedelta(days=1)}).held, {})
        self.never_verified(None)

    def test_lost_state_and_good_check_rebuilds_it(self):
        self.write_inputs(None)
        code, out, err, holds = self.gate()
        self.assertEqual((code, holds), (0, ""))
        self.assertEqual(self.state(), {"a": TODAY, "b": TODAY})
        self.assertIn("licence watch: 2 sources never checked before this run", out.splitlines())
        # The next run starts from the rebuilt state.
        (self.dir / "previous.json").write_bytes((self.dir / "state" / "licence-check.json").read_bytes())
        code, out, err, holds = self.gate()
        self.assertEqual((code, holds), (0, ""))
        self.assertIn("licence watch: 0 sources never checked before this run", out.splitlines())

    def test_approval_counts_only_with_a_valid_state(self):
        # m-2 in its closed form: counsel's approval of two days ago stands for a good check only
        # next to a valid state; without one, a failed check holds the source.
        self.server.routes["/a/LICENSE"] = (503, b"")
        self.prints["a"][0]["approved"] = (TODAY - datetime.timedelta(days=2)).isoformat()
        self.assertEqual(self.check(None).held, {"a": "unverified"})
        for bad in (None, b"{", lw.check_json_bytes({"b": TODAY + datetime.timedelta(days=1)})):
            self.write_inputs(bad)
            if bad is None:
                (self.dir / "previous.json").unlink(missing_ok=True)
            self.assertEqual(self.gate()[3], "a:unverified\n", bad)
        # With a valid state (even one that does not name the source, or an old date), the approval counts.
        self.assertEqual(self.check({}).held, {})
        self.assertEqual(self.check({"a": TODAY - datetime.timedelta(days=90)}).held, {})
        self.write_inputs(lw.check_json_bytes({"b": TODAY}))
        self.assertEqual(self.gate()[3], "")

    def test_changed_print_never_excused_by_another_approval(self):
        # m-2: a source with two fingerprints. A changed one holds it whatever the approval of the other; an
        # unreachable one counts only its own approval.
        notice = b"NOTICE: data under CC BY 4.0\n"
        self.server.routes["/a/NOTICE"] = (200, notice)
        fresh = (TODAY - datetime.timedelta(days=1)).isoformat()
        self.prints["a"] = [row("/a/LICENSE", LICENCE, approved=fresh), row("/a/NOTICE", notice)]
        old = {"a": TODAY - datetime.timedelta(days=30), "b": TODAY}
        self.assertEqual(self.check(old).held, {})
        self.server.routes["/a/NOTICE"] = (200, notice.replace(b"BY", b"BY-NC"))
        self.assertEqual(self.check(old).held, {"a": "licence"})
        self.assertEqual(self.check({"a": TODAY, "b": TODAY}).held, {"a": "licence"})
        self.server.routes["/a/NOTICE"] = (503, b"")
        self.assertEqual(self.check(old).held, {"a": "unverified"})
        # Its own approval does count (with a valid state).
        self.prints["a"][1]["approved"] = fresh
        self.assertEqual(self.check(old).held, {})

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
        self.assertEqual(holds, "")

    def test_publishing_run_needs_counsels_issue_title(self):
        # m-1: while counsel's issue title is pending, no publishing run goes on (its holds would reach the lists with
        # no issue at all); a run that does not publish is not stopped.
        self.write_inputs()
        with mock.patch.object(lw, "ISSUE_TITLE", None):
            self.assertEqual(self.gate(publish="false")[0], 0)
            code, out, err, holds = self.gate(publish="true")
            self.assertEqual(code, 1)
            self.assertIn("issue title", err)
        self.assertEqual(self.gate(publish="true")[0], 0)

    def test_ci_output_names_no_source_nor_reason(self):
        self.server.routes["/a/LICENSE"] = (404, b"")
        self.server.routes["/b/README.md"] = (200, README.replace(b"CC-BY-4.0.", b"CC-BY-NC-4.0."))
        self.prints = {"source-alpha": self.prints["a"], "source-beta": self.prints["b"]}
        (self.dir / "sources.json").write_text(json.dumps({"version": 1, "sources": [{"id": "source-alpha"},
                                                                                      {"id": "source-beta"}]}))
        (self.dir / "prints.json").write_text(json.dumps({"version": 1, "sources": self.prints}))
        for code, out, err in (self.gate()[:3], self.watch()):
            self.assertIn(code, (0, 2))
            for text in (out, err, (self.dir / "summary.md").read_text()):
                self.assertNotIn("source-", text)
                for word in ("gone", "unverified", "changed", "404"):
                    self.assertNotIn(word, text)
        self.assertEqual((self.dir / "holds.txt").read_text(), "source-alpha:gone\nsource-beta:licence\n")
        # The details are for a local run only.
        code, out, err = self.run_main("watch", "--details")
        self.assertIn("held source-alpha:gone", out)

    def test_bad_prints_file_fails_the_gate(self):
        self.write_inputs()
        (self.dir / "prints.json").write_text("{}")
        self.assertEqual(self.gate()[0], 1)

class CutBodies(Base):
    def test_a_document_cut_half_way_is_unreachable_and_never_a_change(self):
        for n, chunked in enumerate((False, True), 1):
            self.server.cut, self.server.cut_chunked = "/a/LICENSE", chunked
            with self.assertRaises(lw.Unreachable):
                self.fetch_local(self.base + "/a/LICENSE")
            self.assertEqual(self.server.hits["/a/LICENSE"], n * lw.ATTEMPTS)
        self.server.cut = None
        self.assertEqual(self.fetch_local(self.base + "/a/LICENSE"), LICENCE)


class ErrorBodiesClosed(unittest.TestCase):
    """An HTTP error response is closed where it is caught, on Gone and on every retry: left to the collector,
    Python warns about it on stderr, with its status in the text."""

    def fetch_with(self, code):
        bodies, errors = [], []

        class Opener:
            def open(self, url, timeout=None):
                bodies.append(io.BytesIO(b"error page"))
                # Held here, so the collector cannot close the body for the code under test.
                errors.append(urllib.error.HTTPError(url, code, "x", {}, bodies[-1]))
                raise errors[-1]

        fetch = lw.http_fetcher(opener=Opener(), sleep=lambda s: None)
        with self.assertRaises((lw.Gone, lw.Unreachable)):
            fetch("https://example.org/licence")
        return bodies

    def test_gone_closes_the_body(self):
        bodies = self.fetch_with(404)
        self.assertEqual(len(bodies), 1)
        self.assertTrue(bodies[0].closed)

    def test_every_retried_5xx_body_is_closed(self):
        bodies = self.fetch_with(503)
        self.assertEqual(len(bodies), lw.ATTEMPTS)
        self.assertTrue(all(b.closed for b in bodies))


if __name__ == "__main__":
    unittest.main()
