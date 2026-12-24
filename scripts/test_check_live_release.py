#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests of scripts/check_live_release.py (plan 5c Task FP-4; decisions-7 §66.3.6): the live release is checked at
the start of every run; a match goes to the run summary and the release notes by hash; nothing is deleted or
switched off."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_live_release as clr  # noqa: E402
import cross_check_sources as ccs  # noqa: E402
import publish_lists  # noqa: E402
from test_fp_triage import release_dir  # noqa: E402
from test_cross_check_sources import FIXTURE_PSL, step_names, step_text  # noqa: E402

LIVE_STEP = "live release check"


def inputs(d):
    files = {"psl": FIXTURE_PSL.decode(), "never-block": "protegido.test\n",
             "brands": '{"version":1,"brands":[{"id":"m","tokens":["marca"],"domains":["marca.test"]}]}',
             "tenancy": "plataforma.test\thttps://plataforma.test/\t2026-12-20\n", "hosting": "pages.dev\n",
             "canaries": "canario.test\n", "regression": "name\texpected_rule\tcrux_2026_11\n"}
    for k, v in files.items():
        Path(d, k).write_text(v, encoding="utf-8")
    return ["--psl", str(Path(d, "psl")), "--never-block", str(Path(d, "never-block")), "--brands",
            str(Path(d, "brands")), "--tenancy", str(Path(d, "tenancy")), "--hosting", str(Path(d, "hosting")),
            "--canaries", str(Path(d, "canaries")), "--regression", str(Path(d, "regression"))]


class LiveRelease(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_check(self, release, extra=("--popularity-pending",)):
        lines = []
        argv = ["check", "--release-dir", str(release), "--out", str(self.dir / "hits"), "--summary",
                str(self.dir / "summary")] + inputs(self.dir) + list(extra)
        self.assertEqual(clr.main(argv, out=lines.append), 0)  # never fails the run
        return lines

    def test_live_release_hit_goes_to_summary_and_release_notes(self):
        rel = release_dir({"phishing": [("login.protegido.test", False), ("estafa.test", False),
                                        ("marca.test", True), ("pages.dev", False), ("canario.test", False)]})
        try:
            lines = self.run_check(rel)
        finally:
            shutil.rmtree(rel)
        want = sorted(["live-release-hit phishing rule=1 sha256=%s" % ccs.sha12("pages.dev"),
                       "live-release-hit phishing rule=3 sha256=%s" % ccs.sha12("marca.test"),
                       "live-release-hit phishing rule=canary sha256=%s" % ccs.sha12("canario.test")])
        self.assertEqual(sorted(l for l in lines if l.startswith("live-release-hit")), want)
        summary = (self.dir / "summary").read_text(encoding="utf-8")
        for w in want:
            self.assertIn("- " + w, summary)
        for name in ("protegido", "marca", "pages", "canario", "estafa"):
            self.assertNotIn(name, summary)
            self.assertNotIn(name, "\n".join(lines))
        # Review of FP-4, M-6: the check runs in the dry run too, and before steps that can fail: never «this run».
        self.assertIn("live-release: 3 match(es); a publishing run replaces the lists", lines)
        self.assertNotIn("this run", summary)
        # Into the build's report (out/build.out), then the release notes, by hash.
        build_out = self.dir / "build.out"
        build_out.write_text("manifest-sha256 x\nphishing entries=1\n", encoding="ascii")
        with open(self.dir / "hits", "a", encoding="ascii") as f:
            f.write("not a hit line\n")
        self.assertEqual(clr.main(["notes", "--hits", str(self.dir / "hits"), "--build-out", str(build_out)],
                                  out=lambda _: None), 0)
        report = build_out.read_text(encoding="ascii")
        self.assertNotIn("not a hit line", report)
        note = publish_lists.live_note(report)
        self.assertTrue(note.startswith(publish_lists.LIVE_NOTE_HEADER))
        for w in want:
            self.assertIn(w.replace("live-release-hit ", "- "), note)

    def test_live_release_none_or_unreadable_never_fails(self):
        lines = self.run_check(self.dir / "nothing")
        self.assertEqual(lines, ["live-release none"])
        rel = release_dir(tamper=lambda d: (d / "phishing.kfl").write_bytes(b"x"))
        try:
            lines = self.run_check(rel)
        finally:
            shutil.rmtree(rel)
        self.assertTrue(lines[0].startswith("live-release unreadable"), lines)
        self.assertTrue(lines[0].endswith("; a publishing run replaces it"), lines)
        self.assertEqual((self.dir / "hits").read_text(), "")

    def test_live_release_popularity_is_rule_5(self):
        crux = self.dir / "crux.csv"
        crux.write_text("origin,rank\nhttps://www.famosa.test,1000\n", encoding="utf-8")
        rel = release_dir({"phishing": [("famosa.test", True)]})
        try:
            lines = self.run_check(rel, ["--popularity", str(crux), "--popularity-top", "1000000"])
        finally:
            shutil.rmtree(rel)
        self.assertIn("live-release-hit phishing rule=5 sha256=%s" % ccs.sha12("www.famosa.test"), lines)

    def test_live_release_blocks_the_www_pair_as_the_engine_does(self):
        rel = release_dir({"phishing": [("www.canario.test", False), ("estafa.test", False)]})
        try:
            lines = self.run_check(rel)
            parsed = clr.fp_triage.read_release(rel).lists["phishing"][0]
        finally:
            shutil.rmtree(rel)
        self.assertIn("live-release-hit phishing rule=canary sha256=%s" % ccs.sha12("canario.test"), lines)
        self.assertTrue(clr.blocks(parsed, "www.estafa.test"))
        self.assertFalse(clr.blocks(parsed, "mail.estafa.test"))
        self.assertFalse(clr.blocks(parsed, "www.www.estafa.test"))

    def test_live_release_canary_of_fp0_by_registrable_domain(self):
        # Review of FP-4, M-5: a fp0 name is a canary when CrUX gives it as `www.<name>`.
        crux = self.dir / "crux.csv"
        crux.write_text("origin,rank\nhttps://www.fabricada.test,1000\n", encoding="utf-8")
        argv = ["check", "--out", str(self.dir / "hits")] + inputs(self.dir) + [
            "--popularity", str(crux), "--popularity-top", "1000000"]
        Path(self.dir, "regression").write_text("name\texpected_rule\tcrux_2026_11\nfabricada.test\t5\tnone\n",
                                                encoding="utf-8")
        rel = release_dir({"phishing": [("fabricada.test", False)]})
        lines = []
        try:
            self.assertEqual(clr.main(argv + ["--release-dir", str(rel)], out=lines.append), 0)
        finally:
            shutil.rmtree(rel)
        self.assertIn("live-release-hit phishing rule=canary sha256=%s" % ccs.sha12("fabricada.test"), lines)

    def test_live_release_check_never_deletes_assets(self):
        # Static: the script and its step call no deletion, no workflow switch and no write to the release.
        code = (HERE / "check_live_release.py").read_text(encoding="utf-8").split('"""', 2)[2]
        for word in ("delete", "DELETE", "unlink", "rmtree", "remove(", "workflow", "upload", "PATCH",
                     "urllib", "subprocess", "http"):
            self.assertNotIn(word, code, word)
        for wf in ("lists.yml", "lists-dry-run.yml"):
            names = step_names(wf)
            self.assertEqual(names.index(LIVE_STEP), names.index("fetch sources") + 1, wf)
            step = step_text(wf, LIVE_STEP)
            for word in ("gh release delete", "delete-asset", "gh workflow", "-X DELETE", "--method DELETE",
                         "gh release upload", "gh release edit", "secrets."):
                self.assertNotIn(word, step, (wf, word))
            self.assertIn("scripts/check_live_release.py check", step)
            self.assertIn("continue-on-error: true", step)
        self.assertIn("scripts/check_live_release.py notes", step_text("lists.yml", "false-positive exit gate"))


if __name__ == "__main__":
    unittest.main()
