#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Every Python reader of a lists manifest refuses what korin refuses at the JSON level (decisions-7 §20.1).

fixtures/json/manifest/ is shared with the engine (core/crates/korin-core/tests/manifest.rs
shared_json_level_fixtures_agree): accept-*.json is read, reject-*.json refused, by each reader below. The manifest's
field rules are korin's alone and are not tested here.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_notice_covers  # noqa: E402
import fetch_snapshot  # noqa: E402
import publish_lists  # noqa: E402
import strict_json  # noqa: E402

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "json" / "manifest"


def _snapshot_load(raw):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "manifest.json"
        p.write_bytes(raw)
        return fetch_snapshot._load(p)


def _notice_load(raw):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "manifest.json"
        p.write_bytes(raw)
        return check_notice_covers.load_manifest(p)


READERS = {
    "strict_json.load_manifest": strict_json.load_manifest,
    "fetch_snapshot._load": _snapshot_load,
    "check_notice_covers.load_manifest": _notice_load,
    "publish_lists.read_manifest": lambda raw: publish_lists.read_manifest(raw),
}
REFUSED = (ValueError, fetch_snapshot.SnapshotError, publish_lists.PublishError)


class SharedManifestFixtures(unittest.TestCase):
    def test_every_reader_agrees_with_the_file_name(self):
        files = sorted(FIXTURES.iterdir())
        self.assertGreaterEqual(len(files), 30)
        wrong = []
        for f in files:
            self.assertRegex(f.name, r"^(accept|reject)-.*\.json$")
            raw = f.read_bytes()
            for name, read in READERS.items():
                try:
                    read(raw)
                    accepted = True
                except REFUSED:
                    accepted = False
                if accepted != f.name.startswith("accept-"):
                    wrong.append("%s: %s" % (name, f.name))
        self.assertEqual(wrong, [], "disagree with the file name:\n" + "\n".join(wrong))


class StrictJson(unittest.TestCase):
    def test_loads_refuses_json_level_oddities(self):
        self.assertEqual(strict_json.loads(b' {"a":[1,2.5,"\\u00e9",null,true]} '),
                         {"a": [1, 2.5, "\u00e9", None, True]})
        for bad in (b'\xef\xbb\xbf{}', b'{"a":1,"a":1}', b'{"a":NaN}', b'{"a":-Infinity}', b'"\\ud800"',
                    b'{"\\udc00":1}', b'"\xff"', b'{} {}', "\ufeff{}"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                strict_json.loads(bad)

    def test_a_manifest_has_no_boolean_so_true_is_never_one(self):
        self.assertEqual(strict_json.loads(b'{"size":true}')["size"], 1)  # what plain json would let through
        for bad in (b'{"size":true}', b'{"a":[false]}'):
            with self.assertRaises(ValueError):
                strict_json.load_manifest(bad)


if __name__ == "__main__":
    unittest.main()
