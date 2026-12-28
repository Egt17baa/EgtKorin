#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The lists of the emulator tests (Plan 5c Task 24): make_test_lists.py and make_big_test_lists.py, against the real
`korin` CLI (built on demand) and with a throwaway key made in each run. The defects: a folder the app's build would
not take, one dated at anything but its making, or one smaller than it says."""
import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_snapshot  # noqa: E402
import make_big_test_lists as big  # noqa: E402
import make_test_lists as small  # noqa: E402
import package_certificate  # noqa: E402
import publish_lists  # noqa: E402

ROOT = small.ROOT
SMALL_COUNTS = {"ads": 40, "trackers": 60, "phishing": 10, "shorteners": 5, "hosting": 5}


def setUpModule():
    global KORIN, TMP
    KORIN = Path(os.environ.get("KORIN_BIN", ROOT / "core/target/debug/korin"))
    if "KORIN_BIN" not in os.environ:
        subprocess.run(["cargo", "build", "-p", "korin-cli", "--locked"], cwd=ROOT / "core", check=True)
    TMP = tempfile.TemporaryDirectory()
    small.run_korin(KORIN, "keygen", "--public", Path(TMP.name) / "pub", "--secret", Path(TMP.name) / "sec")


def tearDownModule():
    TMP.cleanup()


def run_main(main, *argv):
    """(exit status, stdout, stderr) of a script's main."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main([str(a) for a in argv])
    return rc, out.getvalue(), err.getvalue()


class Folder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.public, self.secret = Path(TMP.name) / "pub", Path(TMP.name) / "sec"

    def manifest(self, folder):
        doc = json.loads((folder / "manifest.json").read_text(encoding="ascii"))
        return doc, {entry["kind"]: entry for entry in doc["lists"]}

    def assert_dated_now(self, folder):
        at = datetime.datetime.strptime(self.manifest(folder)[0]["generated_at"], "%Y-%m-%dT%H:%M:%SZ")
        age = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - at
        self.assertLess(abs(age.total_seconds()), 120)


class SmallLists(Folder):
    def test_the_build_takes_the_folder_with_the_test_key_and_not_with_the_real_one(self):
        rc, out, err = run_main(small.main, "--korin", KORIN, "--secret", self.secret, "--out", self.dir / "lists")
        self.assertEqual(0, rc, err)
        self.assert_dated_now(self.dir / "lists")
        # As android/app/build.gradle.kts asks for the snapshot, the lock's floor and the copyleft rule included.
        argv = ["--korin", str(KORIN), "--from", str(self.dir / "lists"), "--out", str(self.dir / "assets"),
                "--lock", str(ROOT / "android" / "lists-snapshot.lock"), "--refuse-copyleft",
                "--legal-out", str(self.dir / "legal")]
        rc, _, err = run_main(fetch_snapshot.main, "--public", self.public, *argv)
        self.assertEqual(0, rc, err)
        rc, _, _ = run_main(fetch_snapshot.main, "--public", ROOT / "data" / "keys" / "lists.pub", *argv)
        self.assertNotEqual(0, rc, "the real key must not accept the test lists")

    def test_kinds_are_the_published_ones_without_malware_or_psl(self):
        small.make(KORIN, self.secret, self.dir / "lists")
        self.assertEqual({"ads", "trackers", "phishing", "shorteners", "hosting", "hashes", "stalkerware"},
                         set(self.manifest(self.dir / "lists")[1]))
        self.assertIn("phishing-ejemplo.test", small.MADE_UP["phishing"])
        self.assertIn("corto.test", small.MADE_UP["shorteners"])
        self.assertTrue(small.own_names(small.OWN_LISTS / "ads.txt"))

    def test_the_stalkerware_list_has_made_up_files_and_pairs(self):
        small.make(KORIN, self.secret, self.dir / "lists")
        entry = self.manifest(self.dir / "lists")[1]["stalkerware"]
        self.assertRegex(entry["file"], r"^stalkerware-[0-9a-f]{16}\.khs$")
        data = (self.dir / "lists" / entry["file"]).read_bytes()
        values = {data[i:i + 32].hex() for i in range(12, len(data), 32)}
        pairs = {package_certificate.value(p, c) for p, c in small.MADE_UP_PAIRS}
        self.assertNotIn(None, pairs)
        self.assertTrue(pairs < values)
        self.assertEqual(len(values), len(pairs) + small.MADE_UP_SPY_FILES)
        self.assertTrue(all(p.startswith("com.example.") for p, _ in small.MADE_UP_PAIRS))

    def test_no_domain_is_printed(self):
        _, out, err = run_main(small.main, "--korin", KORIN, "--secret", self.secret, "--out", self.dir / "lists")
        self.assertNotIn(".test", out + err)

    def test_a_folder_with_files_is_refused(self):
        (self.dir / "lists").mkdir()
        (self.dir / "lists" / "old").write_text("x")
        rc, _, err = run_main(small.main, "--korin", KORIN, "--secret", self.secret, "--out", self.dir / "lists")
        self.assertEqual(1, rc)
        self.assertIn("not empty", err)


class BigLists(Folder):
    def test_entries_is_one_and_a_half_times_the_largest_measured_list(self):
        self.assertEqual(636_906, big.entries_for(big.MEASURED.values()))
        self.assertEqual(2, big.entries_for([1]))
        self.assertEqual(3, big.entries_for([1, 2]))

    def test_every_list_has_the_entries_it_says(self):
        rc, out, err = run_main(big.main, "--korin", KORIN, "--secret", self.secret, "--entries", 300,
                                "--out", self.dir / "one")
        self.assertEqual(0, rc, err)
        self.assertIn("list phishing: 300 entries", out)
        self.assertIn("list malware: 300 entries", out)
        self.assertIn("list trackers: 424604 entries", out)
        counts, sizes = big.make(KORIN, self.secret, 300, self.dir / "two", SMALL_COUNTS)
        self.assertEqual({**SMALL_COUNTS, "phishing": 300, "malware": 300, "psl": big.PSL_RULES}, counts)
        # A KFL2 file grows by eight bytes a name: twice the names, twice the table.
        _, twice = big.make(KORIN, self.secret, 600, self.dir / "three", SMALL_COUNTS)
        self.assertEqual(300 * 8, twice["phishing"] - sizes["phishing"])

    def test_signed_with_the_given_key_and_every_file_matches(self):
        folder = self.dir / "lists"
        big.make(KORIN, self.secret, 20, folder, SMALL_COUNTS)
        self.assert_dated_now(folder)
        small.run_korin(KORIN, "manifest", "verify", "--public", self.public, "--sig", folder / "manifest.sig",
                        folder / "manifest.json")
        doc, lists = self.manifest(folder)
        self.assertEqual({"ads", "trackers", "phishing", "malware", "shorteners", "hosting", "psl"}, set(lists))
        for entry in doc["lists"]:
            self.assertEqual(entry["size"], (folder / entry["file"]).stat().st_size)
            self.assertRegex(entry["file"], publish_lists.FILE_RE)

    def test_without_a_key_it_makes_one_and_leaves_only_the_public_half(self):
        folder = self.dir / "lists"
        big.make(KORIN, None, 20, folder, SMALL_COUNTS)
        small.run_korin(KORIN, "manifest", "verify", "--public", folder / "lists.pub", "--sig", folder / "manifest.sig",
                        folder / "manifest.json")
        self.assertEqual([], [p.name for p in folder.iterdir() if "key" in p.name or "sec" in p.name])

    def test_no_entries_is_refused(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            big.main(["--entries", "0", "--out", str(self.dir / "lists")])


if __name__ == "__main__":
    unittest.main()
