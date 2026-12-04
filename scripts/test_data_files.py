#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sanity checks for data/sources.json, the own lists and never-block.txt."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEGAL = ROOT / "docs" / "legal" / "fuentes-de-datos.md"
FIELDS = {"id", "kind", "format", "url", "archive", "auth", "max_bytes", "name", "license", "legal"}
KINDS = {"ads", "trackers", "phishing", "malware", "hashes"}
FORMATS = {"hosts", "domains", "adblock", "hashes"}
APPROVED = {
    "shadowwhisperer-ads", "anudeep-adservers", "shadowwhisperer-tracking",
    "perflyst-android-tracking", "perflyst-session-replay", "cert-polska",
    "shadowwhisperer-malware",
}
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def domains(path):
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if line:
            out.append((n, line))
    return out


def legal_anchors():
    anchors = set()
    for line in LEGAL.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^#{1,6}\s+(.*?)\s*$", line)
        if m:
            anchors.add(re.sub(r"[^a-z0-9 _-]", "", m.group(1).lower()).replace(" ", "-"))
    return anchors


class SourcesJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((ROOT / "data" / "sources.json").read_text(encoding="utf-8"))

    def test_top_level(self):
        self.assertEqual(set(self.doc), {"version", "sources"})
        self.assertEqual(self.doc["version"], 1)
        self.assertIsInstance(self.doc["sources"], list)

    def test_each_source(self):
        anchors = legal_anchors()
        for s in self.doc["sources"]:
            sid = s.get("id")
            self.assertEqual(set(s), FIELDS, sid)
            self.assertRegex(sid, r"^[a-z0-9-]{1,32}$")
            self.assertIn(s["kind"], KINDS, sid)
            self.assertIn(s["format"], FORMATS, sid)
            self.assertTrue(s["url"].startswith("https://") and len(s["url"]) > 8, sid)
            self.assertIn(s["archive"], (None, "zip"), sid)
            self.assertIsNone(s["auth"], sid)
            self.assertIs(type(s["max_bytes"]), int, sid)
            self.assertGreater(s["max_bytes"], 0, sid)
            for k in ("name", "license"):
                self.assertTrue(isinstance(s[k], str) and s[k], f"{sid}.{k}")
            prefix = "docs/legal/fuentes-de-datos.md#"
            self.assertTrue(s["legal"].startswith(prefix), sid)
            self.assertIn(s["legal"][len(prefix):], anchors, sid)

    def test_ids_unique_and_approved(self):
        ids = [s["id"] for s in self.doc["sources"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), APPROVED)

    def test_no_hashes_source_yet(self):
        self.assertFalse([s for s in self.doc["sources"] if s["kind"] == "hashes"])


class DomainFiles(unittest.TestCase):
    def check(self, path):
        entries = domains(path)
        self.assertTrue(entries, path.name)
        seen = set()
        for n, d in entries:
            self.assertRegex(d, DOMAIN, f"{path.name}:{n}")
            self.assertNotIn(d, seen, f"{path.name}:{n} duplicate")
            seen.add(d)
        return seen

    def test_own_lists_and_never_block(self):
        ads = self.check(ROOT / "data" / "lists" / "ads.txt")
        trackers = self.check(ROOT / "data" / "lists" / "trackers.txt")
        never = self.check(ROOT / "data" / "never-block.txt")
        for required in ("github.com", "api.github.com", "raw.githubusercontent.com", "f-droid.org",
                         "connectivitycheck.gstatic.com", "wikipedia.org"):
            self.assertIn(required, never)
        self.assertFalse(ads & trackers)
        for d in ads | trackers:
            labels = d.split(".")
            for i in range(len(labels) - 1):
                self.assertNotIn(".".join(labels[i:]), never, d)

    def test_own_lists_have_license_header(self):
        for name in ("ads.txt", "trackers.txt"):
            head = (ROOT / "data" / "lists" / name).read_text(encoding="utf-8")[:600]
            self.assertIn("Apache-2.0", head)
            self.assertIn("Inclusion criterion", head)


if __name__ == "__main__":
    unittest.main()
