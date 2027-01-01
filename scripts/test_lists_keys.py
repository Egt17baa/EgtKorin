#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The public keys of the lists are the same in data/keys, in README.md and in docs/claves.md, and the build of the APK
takes the snapshot signed with any of them, as the app does (CRY-011)."""
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXTS = ("README.md", "docs/claves.md")
# «`data/keys/lists.pub`): `<hex>`», in one line or two.
WRITTEN = re.compile(r"`data/keys/([^`]*)`\)?:\s+`([^`]*)`")


def problems(root):
    keys = {p.name: p.read_text(encoding="utf-8").strip() for p in (root / "data/keys").iterdir()}
    out = ["data/keys/%s: not a public key of the lists" % n for n, k in sorted(keys.items())
           if n not in ("lists.pub", "lists-previous.pub") or not re.fullmatch(r"[0-9a-f]{64}", k)]
    if "lists.pub" not in keys:
        out.append("data/keys/lists.pub: missing")
    for text in TEXTS:
        if sorted(WRITTEN.findall((root / text).read_text(encoding="utf-8"))) != sorted(keys.items()):
            out.append("%s: not the keys of data/keys" % text)
    return out


class Keys(unittest.TestCase):
    def test_the_three_say_the_same(self):
        self.assertEqual(problems(ROOT), [])

    def test_any_difference_is_seen(self):
        key, other = (ROOT / "data/keys/lists.pub").read_text(encoding="utf-8").strip(), "0" * 64
        line = "Clave (`data/keys/lists-previous.pub`):\n`%s`\n" % other

        def edit(d, name, change):
            (d / name).write_text(change((d / name).read_text(encoding="utf-8")), encoding="utf-8")
        for what, change, want in (
                ("another key", lambda d: edit(d, "data/keys/lists.pub", lambda s: other), 2),
                ("one more", lambda d: (d / "data/keys/lists-previous.pub").write_text(other), 2),
                ("one more, written in both", lambda d: ((d / "data/keys/lists-previous.pub").write_text(other),
                                                         [edit(d, t, lambda s: s + line) for t in TEXTS]), 0),
                ("another name", lambda d: (d / "data/keys/other.pub").write_text(other), 3),
                ("one text", lambda d: edit(d, "README.md", lambda s: s.replace(key, other)), 1),
                ("the other", lambda d: edit(d, "docs/claves.md", lambda s: s.replace(key, other)), 1),
                ("not there", lambda d: (d / "data/keys/lists.pub").unlink(), 3)):
            with self.subTest(what), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                for name in ("data/keys/lists.pub",) + TEXTS:
                    (d / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(ROOT / name, d / name)
                change(d)
                self.assertEqual(len(problems(d)), want, problems(d))

    def test_the_build_gives_every_key_to_the_snapshot(self):
        # One file is not enough in a rotation: what is published is still signed with the other one.
        text = (ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8")
        code = "\n".join(l for l in text.split("\n") if not l.strip().startswith(("//", "*", "/*")))
        self.assertNotIn("lists.pub", code)
        self.assertEqual(re.findall(r"publicKeys\.from\((.*)\)", code), ["listsPublicKeyFiles"])
        self.assertRegex(code, r'val listsPublicKeyFiles: List<File> =\s+rootDir\s+\.resolve\("\.\./data/keys"\)\s+'
                               r'\.canonicalFile\s+\.listFiles \{ f -> f\.isFile && f\.name\.endsWith\("\.pub"\) \}')
        self.assertRegex(code, r"val listsPublicKeysHex: List<String> =\s+listsPublicKeyFiles\s+\.map")
        self.assertRegex(code, r'add\("--public"\)\s+addAll\(publicKeys\.files\.map \{ it\.path \}\.sorted\(\)\)')
        # A new key alone makes the task run again: the folder's files are its input.
        self.assertRegex(code, r"@get:InputFiles\s+@get:PathSensitive\(PathSensitivity\.NONE\)\s+"
                               r"abstract val publicKeys: ConfigurableFileCollection")


if __name__ == "__main__":
    unittest.main()
