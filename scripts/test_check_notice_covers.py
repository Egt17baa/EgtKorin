#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_notice_covers.py (Plan 5b Task 7c)."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_notice_covers as cnc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ECHAP = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"


def manifest(*sources):
    """A manifest whose sources are (name, url, license) tuples, split over two lists."""
    objs = [{"name": n, "url": u, "license": lic} for n, u, lic in sources]
    return {"format": 1, "generated_at": "2026-12-11T00:00:00Z", "lists": [
        {"id": "hashes", "kind": "hashes", "file": "hashes-0000000000000000.khs", "sha256": "0" * 64, "size": 12,
         "sources": objs[:1]},
        {"id": "malware", "kind": "malware", "file": "malware-0000000000000000.kfl", "sha256": "0" * 64,
         "size": 12, "sources": objs[1:]},
    ]}


class RepoUrl(unittest.TestCase):
    def test_shapes(self):
        for url, want in (
            (ECHAP + "samples.csv", "https://github.com/AssoEchap/stalkerware-indicators"),
            (ECHAP + "generated/hosts", "https://github.com/AssoEchap/stalkerware-indicators"),
            ("https://github.com/eset/malware-ioc/archive/refs/heads/master.zip", "https://github.com/eset/malware-ioc"),
            ("https://github.com/o/r.x-y_z", "https://github.com/o/r.x-y_z"),
        ):
            self.assertEqual(cnc.repo_url(url), want, url)

    def test_unknown_shapes_raise(self):
        for url in ("https://hole.cert.pl/domains/v2/domains.txt", "http://github.com/o/r",
                    "https://raw.githubusercontent.com/o", "https://github.com/o/", "https://x@github.com/o/r",
                    "https://github.com:444/o/r", "https://github.com/o/../r", "https://github.com/o/r\n", 5,
                    "https://raw.githubusercontent.com.evil.example/o/r/x"):
            with self.assertRaises(ValueError, msg=repr(url)):
                cnc.repo_url(url)


class Missing(unittest.TestCase):
    def test_attribution_set_lives_here(self):
        # Audit M1: every licence whose notice must accompany copies (docs/legal/fuentes-de-datos.md).
        # Plan 5c Task 13 (docs/legal/fuentes-de-datos.md §10.8 and §11): the copyleft licences join it.
        self.assertEqual(cnc.ATTRIBUTION_LICENCES, frozenset({"CC-BY-4.0", "MIT", "BSD-2-Clause", "BSD-3-Clause",
                                                              "ISC", "Unlicense", "Apache-2.0", "CC-BY-SA-4.0",
                                                              "GPL-3.0-only", "GPL-3.0-or-later", "MPL-2.0"}))
        self.assertEqual(cnc.NO_NOTICE_LICENCES, frozenset({"CC0-1.0", "LicenseRef-CERT-Polska-Warning-List"}))

    def test_cc_by_spellings_are_rejected_loudly(self):
        # 7c review m4: a CC BY licence written another way must never skip the NOTICE check in silence.
        for lic in ("CC BY 4.0", "cc-by-4.0", "CC-BY 4.0", "CC-BY-4.0 ", "CC_BY_4.0", "CC BY-SA 4.0", "cc-by-sa-4.0",
                    "CC BY"):
            problems = cnc.missing(manifest(("Odd", ECHAP + "samples.csv", lic)), "")
            self.assertEqual(len(problems), 1, lic)
            self.assertIn("not the canonical", problems[0])
        for lic in ("CC0-1.0", "MIT", "LicenseRef-CERT-Polska-Warning-List", "BSD-2-Clause"):
            self.assertFalse(cnc.looks_like_cc_by(lic), lic)
        self.assertTrue(cnc.looks_like_cc_by("CC-BY-4.0"))
        self.assertTrue(cnc.looks_like_cc_by("CC-BY-SA-4.0"))

    def test_cc_by_sa_3_is_rejected(self):
        # §6.1: CC BY-SA 3.0 or earlier is not compatible with the outgoing licences; never «needs no notice».
        for lic in ("CC-BY-SA-3.0", "CC-BY-SA-2.5", "CC-BY-SA-2.0", "CC-BY-SA-1.0", "CC-BY-3.0"):
            self.assertTrue(cnc.looks_like_cc_by(lic), lic)
            problems = cnc.missing(manifest(("Old", ECHAP + "samples.csv", lic)),
                                   "https://github.com/AssoEchap/stalkerware-indicators\n")
            self.assertEqual(len(problems), 1, lic)
            self.assertIn("not the canonical", problems[0])

    def test_nc_and_nd_are_rejected(self):
        for lic in ("CC-BY-NC-4.0", "CC-BY-ND-4.0", "CC-BY-NC-SA-4.0", "CC-BY-NC-ND-4.0", "CC BY-NC 4.0"):
            self.assertTrue(cnc.looks_like_cc_by(lic), lic)
            problems = cnc.missing(manifest(("NC", ECHAP + "samples.csv", lic)),
                                   "https://github.com/AssoEchap/stalkerware-indicators\n")
            self.assertEqual(len(problems), 1, lic)

    def test_copyleft_sources_need_their_repository_in_notice(self):
        for lic in ("CC-BY-SA-4.0", "GPL-3.0-only", "GPL-3.0-or-later", "MPL-2.0"):
            m = manifest(("Src", "https://raw.githubusercontent.com/o/r/main/x.txt", lic))
            self.assertEqual(len(cnc.missing(m, "")), 1, lic)
            self.assertEqual(cnc.missing(m, "- Src - https://github.com/o/r\n"), [], lic)

    def test_cc_by_source_covered(self):
        m = manifest(("Echap (hashes)", ECHAP + "samples.csv", "CC-BY-4.0"),
                     ("Echap (C2 domains)", ECHAP + "generated/hosts", "CC-BY-4.0"),
                     ("Other", "https://hole.cert.pl/domains/v2/domains.txt", "LicenseRef-CERT-Polska-Warning-List"))
        notice = "- Echap - https://github.com/AssoEchap/stalkerware-indicators - files\n"
        self.assertEqual(cnc.missing(m, notice), [])
        # A licence that needs no notice (CC0, the CERT Polska policy) needs no NOTICE line.
        self.assertEqual(cnc.missing(manifest(("CC0 one", "https://github.com/a/b/x", "CC0-1.0")), ""), [])

    def test_notice_licences_need_repo_and_licence_text(self):
        # Audit M1: an MIT/BSD/ISC/Unlicense/Apache source missing from NOTICE is an error.
        cases = {"MIT": cnc.LICENCE_TEXT_MARKERS["MIT"], "BSD-2-Clause": cnc.LICENCE_TEXT_MARKERS["BSD-2-Clause"],
                 "BSD-3-Clause": cnc.LICENCE_TEXT_MARKERS["BSD-3-Clause"], "ISC": cnc.LICENCE_TEXT_MARKERS["ISC"],
                 "Apache-2.0": cnc.LICENCE_TEXT_MARKERS["Apache-2.0"], "Unlicense": ""}
        for lic, text in cases.items():
            m = manifest(("Src", "https://raw.githubusercontent.com/o/r/main/x.txt", lic))
            self.assertGreaterEqual(len(cnc.missing(m, "")), 1, lic)
            self.assertEqual(len(cnc.missing(m, text + "\n")), 1, lic)
            got = cnc.missing(m, "- Src - https://github.com/o/r\n")
            self.assertEqual(len(got), 0 if lic == "Unlicense" else 1, lic)
            if lic != "Unlicense":
                self.assertIn("licence text", got[0])
            self.assertEqual(cnc.missing(m, "- Src - https://github.com/o/r\n" + text + "\n"), [], lic)

    def test_unknown_licence_fails(self):
        for lic in ("GPL-2.0-only", "WTFPL", "", "mit", "MPL-1.1", "LGPL-2.1-only"):
            got = cnc.missing(manifest(("Src", "https://github.com/o/r", lic)), "https://github.com/o/r")
            self.assertEqual(len(got), 1, lic)

    def test_cc_by_source_missing_from_notice_fails(self):
        m = manifest(("Echap (hashes)", ECHAP + "samples.csv", "CC-BY-4.0"),
                     ("Echap (C2 domains)", ECHAP + "generated/hosts", "CC-BY-4.0"))
        for notice in ("", "https://github.com/AssoEchap/stalkerware-indicators-old\n",
                       "https://github.com/AssoEchap/stalkerware\n"):
            got = cnc.missing(m, notice)
            self.assertEqual(len(got), 2, notice)
            self.assertIn("Echap (hashes)", got[0])

    def test_unknown_url_shape_fails(self):
        m = manifest(("Odd", "https://example.org/list.txt", "CC-BY-4.0"))
        got = cnc.missing(m, "https://example.org\n")
        self.assertEqual(len(got), 1)
        self.assertIn("Odd", got[0])

    def test_non_github_source_without_attribution_url_fails(self):
        # §6.1: repo_url never guesses a page on another host; without attribution_url the source fails.
        psl = "https://publicsuffix.org/list/public_suffix_list.dat"
        m = manifest(("Public Suffix List", psl, "MPL-2.0"))
        self.assertEqual(len(cnc.missing(m, "https://publicsuffix.org/\n")), 1)
        self.assertEqual(len(cnc.missing(m, "https://publicsuffix.org/\n", {psl: None})), 1)

    def test_attribution_url_replaces_the_derived_repository(self):
        psl = "https://publicsuffix.org/list/public_suffix_list.dat"
        m = manifest(("Public Suffix List", psl, "MPL-2.0"))
        attribution = {psl: "https://publicsuffix.org/"}
        self.assertEqual(cnc.missing(m, "- PSL - https://publicsuffix.org/ - MPL-2.0\n", attribution), [])
        got = cnc.missing(m, "- PSL - https://publicsuffix.org/learn - MPL-2.0\n", {psl: "https://publicsuffix.org/x"})
        self.assertEqual(len(got), 1)
        self.assertIn("https://publicsuffix.org/x is not in NOTICE", got[0])
        # Not relaxed for GitHub sources either: the attribution URL, when given, is what NOTICE must hold.
        gh = "https://raw.githubusercontent.com/o/r/main/x.txt"
        m = manifest(("Src", gh, "GPL-3.0-only"))
        self.assertEqual(len(cnc.missing(m, "https://github.com/o/r\n", {gh: "https://o.example/r"})), 1)
        for bad in ("http://publicsuffix.org/", "https://x y/", 5, "https://u@publicsuffix.org/"):
            got = cnc.missing(manifest(("PSL", psl, "MPL-2.0")), "%s\n" % bad, {psl: bad})
            self.assertEqual(len(got), 1, bad)

    def test_attribution_urls_read_from_sources_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sources.json"
            p.write_text(json.dumps({"version": 1, "sources": [
                {"id": "a", "url": "https://publicsuffix.org/list/public_suffix_list.dat",
                 "attribution_url": "https://publicsuffix.org/"},
                {"id": "b", "url": "https://github.com/o/r"}]}), encoding="utf-8")
            self.assertEqual(cnc.attribution_urls(p),
                             {"https://publicsuffix.org/list/public_suffix_list.dat": "https://publicsuffix.org/"})
            p.write_text('{"version": 1, "sources": [{"url": "x", "url": "y"}]}', encoding="utf-8")
            with self.assertRaises(ValueError):
                cnc.attribution_urls(p)

    def test_malformed_manifest_raises(self):
        for bad in ([], {"lists": 5}, {"lists": [{"sources": [5]}]},
                    {"lists": [{"sources": [{"name": "n", "url": 1, "license": "CC-BY-4.0"}]}]}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                cnc.missing(bad, "")


class Cli(unittest.TestCase):
    def run_main(self, m, notice):
        with tempfile.TemporaryDirectory() as d:
            mp, np_ = Path(d) / "manifest.json", Path(d) / "NOTICE"
            mp.write_text(m if isinstance(m, str) else json.dumps(m), encoding="utf-8")
            np_.write_text(notice, encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cnc.main(["--manifest", str(mp), "--notice", str(np_)])
            return code, out.getvalue() + err.getvalue()

    def test_exit_codes(self):
        m = manifest(("Echap (hashes)", ECHAP + "samples.csv", "CC-BY-4.0"))
        self.assertEqual(self.run_main(m, "https://github.com/AssoEchap/stalkerware-indicators")[0], 0)
        code, out = self.run_main(m, "nothing")
        self.assertEqual(code, 1)
        self.assertIn("Echap (hashes)", out)
        self.assertEqual(self.run_main("{not json", "x")[0], 1)

    def test_check_notice_covers_accepts_withheld_manifest(self):
        # Plan 5c Task FP-3, amendment 67: a manifest that withholds a kind is read like any other.
        m = manifest(("Echap (hashes)", ECHAP + "samples.csv", "CC-BY-4.0"))
        m["withheld"] = ["phishing"]
        m["incomplete"] = ["hashes"]
        self.assertEqual(self.run_main(m, "https://github.com/AssoEchap/stalkerware-indicators")[0], 0)
        self.assertEqual(self.run_main(m, "nothing")[0], 1)

    def test_real_notice_covers_real_sources(self):
        # What the published manifest will name: every sources.json entry that is published.
        doc = json.loads((ROOT / "data" / "sources.json").read_text(encoding="utf-8"))
        published = [(s["name"], s["url"], s["license"]) for s in doc["sources"] if s["kind"] != "exclude"]
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        attribution = cnc.attribution_urls(ROOT / "data" / "sources.json")
        self.assertEqual(cnc.missing(manifest(*published), notice, attribution), [])

    def test_main_reads_attribution_urls_from_the_repository_sources_by_default(self):
        psl = "https://publicsuffix.org/list/public_suffix_list.dat"
        m = manifest(("Public Suffix List", psl, "MPL-2.0"))
        with tempfile.TemporaryDirectory() as d:
            sp = Path(d) / "sources.json"
            sp.write_text(json.dumps({"version": 1, "sources": [{"url": psl,
                                                                   "attribution_url": "https://publicsuffix.org/"}]}))
            mp, np_ = Path(d) / "manifest.json", Path(d) / "NOTICE"
            mp.write_text(json.dumps(m), encoding="utf-8")
            np_.write_text("https://publicsuffix.org/\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cnc.main(["--manifest", str(mp), "--notice", str(np_), "--sources", str(sp)]), 0)
                # Without the PSL's attribution_url the page is not derived (not a GitHub host): refused.
                sp.write_text(json.dumps({"version": 1, "sources": []}))
                self.assertEqual(cnc.main(["--manifest", str(mp), "--notice", str(np_), "--sources", str(sp)]), 1)
                # Default: the repository's data/sources.json, which carries the PSL since Plan 5c Task FP-1.
                self.assertEqual(cnc.main(["--manifest", str(mp), "--notice", str(np_)]), 0)


if __name__ == "__main__":
    unittest.main()
