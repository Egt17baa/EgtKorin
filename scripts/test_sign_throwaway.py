#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""sign_throwaway.sh: one key for the APKs of a call, gone when it ends, and nothing badly signed comes out green."""
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_check_apk_cert import output  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "sign_throwaway.sh"
CERT = b"a certificate"
# Stand-ins: each writes what it was told next to the script's answers. The key's directory is the one of --ks.
KEYTOOL = """#!/bin/sh
echo "keytool $1" >> "$LOG"
while [ $# -gt 0 ]; do case "$1" in -keystore) ks="$2";; -file) der="$2";; esac; shift; done
if [ -n "$der" ]; then printf '%s' "$CERT" > "$der"; else echo key > "$ks"; fi
"""
APKSIGNER = """#!/bin/sh
if [ "$1" = verify ]; then
  printf '%s' "$VERIFIED"; exit 0
fi
while [ $# -gt 1 ]; do case "$1" in --ks) echo "ks $2 $(cat "$2")" >> "$LOG";; --out) out="$2";; esac; shift; done
cp "$1" "$out"
"""


class Sign(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name)
        (self.tmp / "keys").mkdir()
        for name in ("one.apk", "two.apk"):
            with zipfile.ZipFile(self.tmp / name, "w") as apk:
                apk.writestr(name, name)

    def sign(self, signer=None, aligned="exit 0", names=("one.apk=1.apk", "two.apk=2.apk")):
        for name, text in (("keytool", KEYTOOL), ("apksigner", APKSIGNER), ("zipalign", "#!/bin/sh\n%s\n" % aligned)):
            (self.tmp / name).write_text(text)
            (self.tmp / name).chmod(0o755)
        env = {"PATH": "%s:%s" % (self.tmp, os.environ["PATH"]), "BUILD_TOOLS": str(self.tmp), "LOG": str(self.tmp / "log"),
               "TMPDIR": str(self.tmp / "keys"), "CERT": CERT.decode(),
               "VERIFIED": output(v2="true", digests=(signer or hashlib.sha256(CERT).hexdigest(),))}
        done = subprocess.run([str(SCRIPT), str(self.tmp / "out")] + ["%s/%s" % (self.tmp, n) for n in names],
                              capture_output=True, text=True, env=env)
        self.assertEqual([], list((self.tmp / "keys").iterdir()), "the key is gone, whatever the end")
        return done

    def test_one_key_signs_all_of_them(self):
        done = self.sign()
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertEqual(["one.apk", "two.apk"], [zipfile.ZipFile(self.tmp / "out" / n).namelist()[0] for n in ("1.apk", "2.apk")])
        log = (self.tmp / "log").read_text().splitlines()
        self.assertEqual(1, log.count("keytool -genkeypair"))
        keys = [l for l in log if l.startswith("ks ")]
        self.assertEqual((2, 1), (len(keys), len(set(keys))))

    def test_another_signer_or_a_bad_alignment_is_red(self):
        self.assertNotEqual(0, self.sign(signer="0" * 64).returncode)
        done = self.sign(aligned="exit 1")
        self.assertNotEqual(0, done.returncode)
        self.assertIn("alignment", done.stdout)

    def test_without_an_apk_it_says_how(self):
        self.assertEqual(2, self.sign(names=()).returncode)


if __name__ == "__main__":
    unittest.main()
