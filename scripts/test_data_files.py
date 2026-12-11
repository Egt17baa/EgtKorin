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
OPTIONAL = {"members", "exclude"}
KINDS = {"ads", "trackers", "phishing", "malware", "hashes"}
FORMATS = {"hosts", "domains", "adblock", "hashes"}
APPROVED = {
    "eset-malware-ioc",
    "shadowwhisperer-ads", "anudeep-adservers", "shadowwhisperer-tracking",
    "perflyst-android-tracking", "perflyst-session-replay", "cert-polska",
    "shadowwhisperer-malware",
    # Plan 4 (dictamen docs/legal/dictamenes/2026-12-06-fuentes-mit-apache.md)
    "durablenapkin-scam", "infinitytec-scams", "shadowwhisperer-scam", "talos-iocs", "nocoin",
    "adguard-cname-trackers",
}
# Downloaded only to be subtracted (kind "exclude"); never published nor in NOTICE.
EXCLUDE_ONLY = {"norwegianlist"}
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def domains(path):
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if line:
            out.append((n, line))
    return out


def legal_tables():
    """Rows of the approved-sources table (section 5) and the names of table 2, by id."""
    rows, names = {}, {}
    for line in LEGAL.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        m = re.match(r"^`([a-z0-9-]+)`$", cells[0]) if len(cells) == 7 else None
        if m:
            archive = re.match(r"^(null|zip)(?: \(`members: \"(.*)\"`\))?$", cells[3])
            if archive is None:  # table header
                continue
            rows[m.group(1)] = {
                "kind": cells[1], "format": cells[2],
                "archive": None if archive.group(1) == "null" else "zip",
                "members": archive.group(2), "license": cells[5],
                "url": cells[6].strip("`"),
            }
        m = re.match(r"^\[`([a-z0-9-]+)`\]\(#", cells[0]) if len(cells) >= 8 else None
        if m:
            names[m.group(1)] = cells[1]
    return rows, names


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
            self.assertTrue(FIELDS <= set(s) <= FIELDS | OPTIONAL, sid)
            if "members" in s:
                self.assertEqual(s["archive"], "zip", sid)
                self.assertTrue(isinstance(s["members"], str) and s["members"], sid)
            self.assertRegex(sid, r"^[a-z0-9-]{1,32}$")
            if sid in EXCLUDE_ONLY:
                self.assertEqual(s["kind"], "exclude", sid)
                self.assertNotEqual(s["format"], "hashes", sid)
            else:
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

    def test_matches_legal_document(self):
        rows, names = legal_tables()
        self.assertEqual(set(rows), APPROVED | EXCLUDE_ONLY)
        for s in self.doc["sources"]:
            sid = s["id"]
            want = rows[sid]
            for k in ("kind", "format", "url", "archive", "license"):
                self.assertEqual(s[k], want[k], f"{sid}.{k}")
            self.assertEqual(s.get("members"), want["members"], f"{sid}.members")
            self.assertEqual(s["name"], names[sid], f"{sid}.name")
            self.assertEqual(s["legal"], f"docs/legal/fuentes-de-datos.md#{sid}", sid)

    def test_ids_unique_and_approved(self):
        ids = [s["id"] for s in self.doc["sources"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), APPROVED | EXCLUDE_ONLY)
        urls = [s["url"] for s in self.doc["sources"]]
        self.assertEqual(len(urls), len(set(urls)))

    def test_exclusions(self):
        by_id = {s["id"]: s for s in self.doc["sources"]}
        used = set()
        for s in self.doc["sources"]:
            for e in s.get("exclude", []):
                self.assertIn(e, by_id, s["id"])
                self.assertNotEqual(e, s["id"])
                used.add(e)
        self.assertEqual(used, EXCLUDE_ONLY)
        # Condition (a) of the 2026-12-06 opinion: NorwegianList is subtracted from durablenapkin.
        self.assertEqual(by_id["durablenapkin-scam"].get("exclude"), ["norwegianlist"])
        # AdGuard: only the combined disguised-trackers file, never the aggressive ones.
        url = by_id["adguard-cname-trackers"]["url"]
        self.assertTrue(url.endswith("/combined_disguised_trackers_justdomains.txt"), url)
        for bad in ("clickthroughs", "microsites", "mail_trackers"):
            self.assertNotIn(bad, url)

    def test_notice_attributions(self):
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for needle in (
            "https://github.com/durablenapkin/scamblocklist", "Copyright (c) 2019 durablenapkin",
            "https://github.com/infinitytec/blocklists", "Copyright (c) 2025 infinitytec",
            "https://github.com/Snota418/Youtube-spam-host-list", "Copyright (c) 2022 Snota418",
            "https://github.com/hoshsadiq/adblock-nocoin-list", "Copyright (c) 2017 Hosh",
            "https://github.com/AdguardTeam/cname-trackers", "Copyright 2021 Adguard Software Ltd",
            "https://github.com/Cisco-Talos/IOCs", "CC0-1.0",
            "ShadowWhisperer BlockLists: Ads, Tracking, Malware, Scam",
        ):
            self.assertIn(needle, notice)
        # Every NOTICE line quoted in a legal card is the real NOTICE line.
        quoted = re.findall(r"`(- [^`]* - https://[^`]*)`", LEGAL.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(quoted), 7)
        for q in quoted:
            self.assertIn(q, notice)
        # Never redistributed, so never attributed as distributed data.
        self.assertNotIn("NorwegianList", notice)
        self.assertNotIn("DandelionSprout", notice)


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

    def test_hashes_allow_file(self):
        # Same rule as `korin lists build --hashes-allow`: lowercase SHA-256 or comment.
        path = ROOT / "data" / "hashes-allow.txt"
        text = path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: Apache-2.0", text)
        for n, line in domains(path):
            self.assertRegex(line, r"^[0-9a-f]{64}$", f"hashes-allow.txt:{n}")

    def check_trackers_doc(self, doc):
        # Same rules the engine applies when it opens a scan context (docs/formats.md).
        self.assertEqual(set(doc), {"format", "license", "trackers"})
        self.assertEqual(doc["format"], 1)
        self.assertEqual(doc["license"], "Apache-2.0")
        self.assertTrue(doc["trackers"])
        # The analyzer's reply names at most 256 ids of at most 64 bytes (docs/formats.md,
        # «Respuesta del analizador»): a signature past either limit fails every app holding it.
        self.assertLessEqual(len(doc["trackers"]), 256)
        ids = set()
        for t in doc["trackers"]:
            self.assertRegex(t["id"], r"^[a-z0-9-]{1,64}$")
            self.assertNotIn(t["id"], ids, f"{t['id']} duplicate")
            ids.add(t["id"])
            self.assertTrue(t["name"].strip(), t["id"])
            self.assertTrue(t["prefixes"], t["id"])
            for prefix in t["prefixes"]:
                self.assertRegex(prefix, r"^L[^;]+/$", f"{t['id']}: {prefix}")

    def test_trackers_json_license_and_ids(self):
        self.check_trackers_doc(json.loads((ROOT / "data" / "trackers.json").read_text(encoding="utf-8")))
        # The APK asset is read with a 1 MiB cap (TrackerSignatures).
        self.assertLessEqual((ROOT / "data" / "trackers.json").stat().st_size, 1 << 20)

    def test_debug_merge_with_the_e2e_signature_stays_valid(self):
        # Plan 5b Task 7: the debug APK's asset is data/trackers.json plus android/e2e-target/tracker.json
        # (Gradle task mergeDebugTrackers). The merged document must still pass the engine's rules, and the e2e
        # entry must never shadow a real signature.
        doc = json.loads((ROOT / "data" / "trackers.json").read_text(encoding="utf-8"))
        extra_doc = json.loads((ROOT / "android" / "e2e-target" / "tracker.json").read_text(encoding="utf-8"))
        self.check_trackers_doc(extra_doc)
        self.assertEqual(len(extra_doc["trackers"]), 1)
        extra = extra_doc["trackers"][0]
        self.assertEqual(extra["id"], "e2e-test")
        self.assertEqual(extra["prefixes"], ["Lio/github/egt17baa/e2etarget/tracker/"])
        self.assertIn(extra["category"], {"ads", "analytics", "crash", "marketing"})
        self.assertNotIn(extra["id"], {t["id"] for t in doc["trackers"]})
        # mergeDebugTrackers writes only these keys and fails the build on any other (Task 7c carry).
        for t in doc["trackers"] + extra_doc["trackers"]:
            self.assertEqual(set(t), {"id", "name", "category", "prefixes"}, t["id"])
        doc["trackers"] = sorted(doc["trackers"] + [extra], key=lambda t: t["id"])
        self.check_trackers_doc(doc)

    def test_trackers_doc_limits_match_the_reply(self):
        def doc(ids):
            return {"format": 1, "license": "Apache-2.0", "trackers": [
                {"id": i, "name": "N", "category": "ads", "prefixes": [f"Lp{n}/"]}
                for n, i in enumerate(ids)]}
        self.check_trackers_doc(doc(["a" * 64]))
        self.check_trackers_doc(doc([f"t{n}" for n in range(256)]))
        for bad in (doc(["a" * 65]), doc([f"t{n}" for n in range(257)])):
            with self.assertRaises(AssertionError):
                self.check_trackers_doc(bad)

    def test_every_id_has_provenance(self):
        # Opinion docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md, condition 4: each
        # signature names the vendor's own documentation page it was written from.
        doc = json.loads((ROOT / "data" / "trackers.json").read_text(encoding="utf-8"))
        rows = {}
        text = (ROOT / "docs" / "legal" / "firmas-de-rastreadores.md").read_text(encoding="utf-8")
        for line in text.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            m = re.match(r"^`([a-z0-9-]+)`$", cells[0]) if len(cells) == 6 else None
            if m:
                self.assertNotIn(m.group(1), rows, f"{m.group(1)} listed twice")
                rows[m.group(1)] = cells
        self.assertEqual(set(rows), {t["id"] for t in doc["trackers"]})
        for t in doc["trackers"]:
            _, name, category, prefixes, url, date = rows[t["id"]]
            self.assertEqual(name, t["name"], t["id"])
            self.assertEqual(category, t["category"], t["id"])
            self.assertEqual(re.findall(r"`(L[^`]+/)`", prefixes), t["prefixes"], t["id"])
            # One or more vendor pages, each as an autolink: <https://…>.
            self.assertRegex(url, r"^<https://[^ <>]+>(, <https://[^ <>]+>)*$", t["id"])
            self.assertRegex(date, r"^\d{4}-\d{2}-\d{2}$", t["id"])

    def test_own_lists_have_license_header(self):
        for name in ("ads.txt", "trackers.txt"):
            head = (ROOT / "data" / "lists" / name).read_text(encoding="utf-8")[:600]
            self.assertIn("Apache-2.0", head)
            self.assertIn("Inclusion criterion", head)


if __name__ == "__main__":
    unittest.main()
