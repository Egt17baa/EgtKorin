#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_closing_change.py: in throwaway repositories, with the real files of this one."""
import contextlib
import datetime
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_closing_change as ccc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TODAY = datetime.date(2027, 2, 10)
LOCK, GATE, NOTICE, POLICY = "android/lists-snapshot.lock", "docs/release-gate.toml", "docs/legal/aviso-legal.md", "docs/legal/privacidad.md"


class Closing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.git("init", "-q", "-b", "main")
        for name in (LOCK, GATE, NOTICE, POLICY, "README.md"):
            (self.dir / name).parent.mkdir(parents=True, exist_ok=True)
            (self.dir / name).write_bytes((ROOT / name).read_bytes())
        self.commit()
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=self.dir, env=env,
                              check=True, capture_output=True, text=True).stdout

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "x")

    def edit(self, name, *changes):
        text = (self.dir / name).read_text(encoding="utf-8")
        for old, new in changes:
            self.assertIn(old, text)
            text = text.replace(old, new, 1)
        (self.dir / name).write_text(text, encoding="utf-8")

    def check(self, base=None):
        self.commit()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = ccc.main(["--repo", str(self.dir), "--base", base or self.base, "--head", "HEAD"], today=TODAY)
        return code, out.getvalue()

    def date(self, name, day="2027-02-01", languages=2, version="v1.0.0", tail=".*"):
        text = (self.dir / name).read_text(encoding="utf-8")
        for pattern, line in ((ccc.STATUS[0], "*Versión de %s. Se aplica a EgtKorin desde la versión %s%s" % (day, version, tail)),
                              (ccc.STATUS[1], "*Version of %s. It applies to EgtKorin from version %s%s" % (day, version, tail)))[:languages]:
            text, n = pattern.subn(lambda _: line, text)
            self.assertEqual(n, 1, (name, line))
        (self.dir / name).write_text(text, encoding="utf-8")

    def test_what_it_is_for(self):
        for name in (NOTICE, POLICY):
            self.date(name)
        self.edit(GATE, ("closed = false\nevidence = \"\"", "closed = true\nevidence = \"run 1, 2027-02-01\""))
        self.edit(LOCK, ("generated_at=2026-12-06", "generated_at=2027-02-02"), ("manifest_sha256=5", "manifest_sha256=6"))
        self.assertEqual(self.check(), (0, "the change has only the snapshot, the evidence and the dates of the legal texts\n"))
        # And dated again.
        self.base = self.git("rev-parse", "HEAD").strip()
        self.date(NOTICE, "2027-02-03")
        self.assertEqual(self.check()[0], 0)

    def test_main_moving_on_is_not_part_of_it(self):
        self.git("checkout", "-qb", "closing")
        self.date(NOTICE)
        self.commit()
        self.git("checkout", "-q", "main")
        self.edit("README.md", ("EgtKorin", "Otro"))
        self.commit()
        self.git("checkout", "-q", "closing")
        (self.dir / LOCK).write_text((self.dir / LOCK).read_text().replace("generated_at=2026-12-06", "generated_at=2027-02-02"))
        self.assertEqual(self.check("main")[0], 0)

    def test_anything_else_is_refused(self):
        def other():
            (self.dir / "core.rs").write_text("x")
        cases = {
            "another file": (other, "core.rs"),
            "the README": (lambda: self.edit("README.md", ("EgtKorin", "Otro")), "README.md"),
            "a file deleted": (lambda: (self.dir / NOTICE).unlink(), NOTICE),
            "a file moved": (lambda: (self.dir / NOTICE).rename(self.dir / "docs/legal/x.md"), "docs/legal/x.md"),
            "a file that can be run": (lambda: (self.dir / LOCK).chmod(0o755), LOCK),
            "a link": (lambda: ((self.dir / LOCK).unlink(), (self.dir / LOCK).symlink_to("../README.md")), LOCK),
            "the text of a condition": (lambda: self.edit(GATE, ("what = \"", "what = \"No ")), GATE),
            "a condition gone": (lambda: self.edit(GATE, ("id = \"CRY-002\"", "id = \"CRY-003\"")), GATE),
            "a condition opened again": (lambda: self.reopened(), GATE),
            "one closed without its evidence": (lambda: self.edit(GATE, ("closed = false", "closed = true")), GATE),
            "a legal text, beyond its date": (lambda: (self.date(POLICY), self.edit(POLICY, ("**1. En pocas palabras.**", "**1.**"))), POLICY),
            "one language dated": (lambda: self.date(POLICY, languages=1), POLICY),
            "two dates": (lambda: (self.date(POLICY), self.edit(POLICY, ("*Version of 2027-02-01", "*Version of 2027-02-02"))), POLICY),
            "a date that is not one": (lambda: self.date(POLICY, "2027-02-31"), POLICY),
            "a date to come": (lambda: self.date(POLICY, "2027-02-11"), POLICY),
            "a date before the project had any of them": (lambda: self.date(POLICY, "2026-12-31"), POLICY),
            "something more beside the date": (lambda: self.date(POLICY, tail=". EgtKorin cobra 10 euros al mes.*"), POLICY),
            "something else for the version": (lambda: self.date(POLICY, version="que quieras"), POLICY),
            "two versions": (lambda: (self.date(POLICY), self.edit(POLICY, ("version v1.0.0", "version v1.0.1"))), POLICY),
            "a snapshot to come": (lambda: self.edit(LOCK, ("generated_at=2026", "generated_at=2099")), LOCK),
            "a comment of the snapshot's lock": (lambda: self.edit(LOCK, ("# Floor", "# No floor")), LOCK),
            "a lock that is not one": (lambda: self.edit(LOCK, ("manifest_sha256=5", "manifest_sha256=x")), LOCK),
            "an older snapshot": (lambda: self.edit(LOCK, ("generated_at=2026", "generated_at=2025")), LOCK),
        }
        for what, (change, name) in cases.items():
            with self.subTest(what):
                change()
                code, said = self.check()
                self.assertEqual(code, 1, said)
                self.assertIn("::error::%s: " % name, said)
                self.git("checkout", "-q", "-B", "main", self.base)

    def reopened(self):
        self.edit(GATE, ("closed = false\nevidence = \"\"", "closed = true\nevidence = \"run 1\""))
        self.commit()
        self.base = self.git("rev-parse", "HEAD").strip()
        self.edit(GATE, ("closed = true\nevidence = \"run 1\"", "closed = false\nevidence = \"\""))

    def test_nothing_or_what_cannot_be_read_is_not_a_good_closing(self):
        out = io.StringIO()
        with contextlib.redirect_stderr(out), contextlib.redirect_stdout(out):
            self.assertEqual(ccc.main(["--repo", str(self.dir), "--base", self.base, "--head", "HEAD"]), 1)
            self.assertEqual(ccc.main(["--repo", str(self.dir), "--base", "no-such", "--head", "HEAD"]), 1)
            self.assertEqual(ccc.main(["--repo", str(self.dir), "--base", "--output=x", "--head", "HEAD"]), 1)
        self.assertFalse((self.dir / "x").exists())


if __name__ == "__main__":
    unittest.main()
