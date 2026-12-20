#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import third_party_licenses as tpl  # noqa: E402

MIT = "Copyright (c) 2020 Someone\n\nPermission is hereby granted, free of charge...\n"


def about(licenses, crates):
    return {"overview": [], "licenses": licenses, "crates": [{"package": {"name": n, "version": v}} for n, v in crates]}


def lic(id_, text, users):
    return {"id": id_, "name": id_ + " licence", "text": text,
            "used_by": [{"crate": {"name": n, "version": v}} for n, v in users]}


class RustTest(unittest.TestCase):
    def test_renders_every_third_party_crate_and_drops_own_crates(self):
        text = tpl.render_rust(about(
            [lic("MIT", MIT, [("zip", "1.0.0"), ("bytes", "1.2.0")]),
             lic("GPL-3.0-only", "GNU GPL", [("korin-core", "0.1.0"), ("korin-jni", "0.1.0")])],
            [("zip", "1.0.0"), ("bytes", "1.2.0"), ("korin-core", "0.1.0"), ("korin-jni", "0.1.0")]))
        self.assertIn("Used by: bytes 1.2.0, zip 1.0.0", text)
        self.assertIn("Copyright (c) 2020 Someone", text)
        self.assertNotIn("korin-core 0.1.0", text)
        self.assertNotIn("korin-jni 0.1.0", text)
        self.assertNotIn("GNU GPL", text)

    def test_a_crate_without_licence_text_fails(self):
        with self.assertRaisesRegex(tpl.LicenceError, "no licence text for: hex 0.4.3"):
            tpl.render_rust(about([lic("MIT", MIT, [("zip", "1.0.0")])], [("zip", "1.0.0"), ("hex", "0.4.3")]))

    def test_an_empty_licence_text_fails(self):
        with self.assertRaisesRegex(tpl.LicenceError, "empty licence text"):
            tpl.render_rust(about([lic("MIT", "  \n", [("zip", "1.0.0")])], [("zip", "1.0.0")]))

    def test_no_third_party_crate_fails(self):
        with self.assertRaises(tpl.LicenceError):
            tpl.render_rust(about([], []))

    def test_a_text_that_the_app_would_split_fails(self):
        with self.assertRaisesRegex(tpl.LicenceError, "section title"):
            tpl.render_rust(about([lic("MIT", "Title\n-----\nbody", [("zip", "1.0.0")])], [("zip", "1.0.0")]))

    def test_output_is_stable(self):
        a = about([lic("MIT", MIT, [("zip", "1.0.0")]), lic("Zlib", "zlib text", [("zlib-rs", "0.5.0")])],
                  [("zlib-rs", "0.5.0"), ("zip", "1.0.0")])
        self.assertEqual(tpl.render_rust(a), tpl.render_rust(json.loads(json.dumps(a))))


def artifact(group, name, version, ids, unknown=None):
    a = {"groupId": group, "artifactId": name, "version": version,
         "spdxLicenses": [{"identifier": i, "name": i, "url": "u"} for i in ids]}
    if unknown:
        a["unknownLicenses"] = unknown
    return a


class AndroidTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_apache_artifacts_get_the_apache_text_and_others_their_notice(self):
        (self.dir / "g__proto.txt").write_text("Copyright 2008 Google Inc.\n\nBSD text\n")
        text = tpl.render_android(
            [artifact("androidx.core", "core", "1.0", ["Apache-2.0"]), artifact("g", "proto", "3", ["BSD-3-Clause"])],
            "APACHE TEXT", self.dir)
        self.assertIn("- androidx.core:core 1.0", text)
        self.assertIn("APACHE TEXT", text)
        self.assertIn("g:proto 3 (BSD-3-Clause)", text)
        self.assertIn("Copyright 2008 Google Inc.", text)

    def test_a_non_apache_artifact_without_its_notice_fails(self):
        with self.assertRaisesRegex(tpl.LicenceError, "missing licence text"):
            tpl.render_android([artifact("g", "proto", "3", ["BSD-3-Clause"])], "APACHE", self.dir)

    def test_an_unidentified_licence_fails(self):
        with self.assertRaisesRegex(tpl.LicenceError, "not identified"):
            tpl.render_android([artifact("g", "x", "1", [], unknown=[{"name": "?", "url": "u"}])], "A", self.dir)

    def test_a_reviewed_unidentified_licence_is_apache_only_exactly_as_reviewed(self):
        # Plan 5c Task 21b: zxing-android-embedded 4.3.0 names Apache-2.0 with a URL licensee does not identify.
        coord = ("com.journeyapps", "zxing-android-embedded", "4.3.0")
        unknown = [{"name": "The Apache License, Version 2.0",
                    "url": "https://github.com/journeyapps/zxing-android-embedded/blob/master/COPYING"}]
        text = tpl.render_android([artifact(*coord, [], unknown=unknown)], "APACHE TEXT", self.dir)
        self.assertIn("- com.journeyapps:zxing-android-embedded 4.3.0", text)
        self.assertIn("APACHE TEXT", text)
        for changed in (("com.journeyapps", "zxing-android-embedded", "4.3.1"), ("com.example", coord[1], coord[2])):
            with self.assertRaisesRegex(tpl.LicenceError, "not identified"):
                tpl.render_android([artifact(*changed, [], unknown=unknown)], "A", self.dir)
        for other in ([{"name": "GPL", "url": unknown[0]["url"]}], unknown + [{"name": "?", "url": "u"}],
                      [{"name": unknown[0]["name"], "url": "https://example.com/COPYING"}]):
            with self.assertRaisesRegex(tpl.LicenceError, "not identified"):
                tpl.render_android([artifact(*coord, [], unknown=other)], "A", self.dir)

    def test_an_artifact_without_licence_fails(self):
        with self.assertRaisesRegex(tpl.LicenceError, "no licence"):
            tpl.render_android([artifact("g", "x", "1", [])], "A", self.dir)


class CheckTest(unittest.TestCase):
    def test_check_fails_on_a_stale_file_and_passes_after_write(self):
        with tempfile.TemporaryDirectory() as d:
            src, out = Path(d) / "about.json", Path(d) / "out.txt"
            src.write_text(json.dumps(about([lic("MIT", MIT, [("zip", "1.0.0")])], [("zip", "1.0.0")])))
            out.write_text("stale\n")
            self.assertEqual(tpl.main(["rust", "--input", str(src), "--check", "--output", str(out)]), 1)
            self.assertEqual(tpl.main(["rust", "--input", str(src), "--write", "--output", str(out)]), 0)
            self.assertEqual(tpl.main(["rust", "--input", str(src), "--check", "--output", str(out)]), 0)

    def test_committed_files_are_well_formed(self):
        for name in ("third-party-rust.txt", "third-party-android.txt"):
            text = (tpl.ROOT / "LICENSES" / name).read_text(encoding="utf-8")
            self.assertTrue(text.startswith("Third-party licences: "), name)
            self.assertIn("Permission is hereby granted" if "rust" in name else "Apache License", text)


if __name__ == "__main__":
    unittest.main()
