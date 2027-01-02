#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""scripts/check_snapshot_age.py: the lists in the APK of a release are 6 days old at most, and its step in release.yml."""
import datetime
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_snapshot_age as csa  # noqa: E402
from test_jdk import steps  # noqa: E402
from test_workflow_needs import job_block  # noqa: E402

NOW = datetime.datetime(2026, 1, 20, 12, tzinfo=datetime.timezone.utc)


class Age(unittest.TestCase):
    def check(self, at="2026-01-20T04:00:00Z", raw=None, name="assets/lists/manifest.json", **extra):
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / "a.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr(name, json.dumps(dict({"format": 1, "generated_at": at, "lists": []}, **extra))
                           if raw is None else raw)
            lines = []
            return csa.main([str(apk)], now=NOW, out=lines.append), "\n".join(lines)

    def test_six_days_pass_and_seven_fail(self):
        for at, code in (("2026-01-20T04:00:00Z", 0), ("2026-01-14T12:00:00Z", 0), ("2026-01-14T11:59:59Z", 1),
                         ("2026-01-13T12:00:00Z", 1)):
            self.assertEqual(self.check(at)[0], code, at)

    def test_a_date_to_come_fails(self):
        for at in ("2026-01-20T12:00:01Z", "2026-01-21T12:00:00Z"):
            code, said = self.check(at)
            self.assertEqual(code, 1)
            self.assertIn("in the future", said)

    def test_a_list_kept_from_before_counts_with_its_own_date(self):
        for at, code in (("2026-01-15T04:00:00Z", 0), ("2026-01-14T04:00:00Z", 1), ("2026-01-22T04:00:00Z", 1)):
            self.assertEqual(self.check(carried=[{"kind": "ads", "generated_at": at}])[0], code, at)

    def test_what_cannot_be_read_fails(self):
        for bad in (dict(at="ayer"), dict(at=None), dict(raw="{"), dict(raw="[]"), dict(name="otro"),
                    dict(carried=["ads"])):
            self.assertEqual(self.check(**bad)[0], 1, bad)
        self.assertEqual(csa.main(["/nothing.apk"], now=NOW, out=lambda _: None), 1)

    def test_the_release_looks_at_the_apk_it_built(self):
        found = steps(job_block("release.yml", "build"))
        names = [next(l.split("name:", 1)[1].strip() for l in s if "name:" in l) for s in found]
        at = names.index("age of the bundled lists (release APK)")
        self.assertLess(names.index("assembleRelease (unsigned)"), at)
        self.assertLess(at, names.index("upload unsigned APK"))
        text = "\n".join(found[at])
        self.assertIn("python3 -I scripts/check_snapshot_age.py android/app/build/outputs/apk/release/app-release-unsigned.apk",
                      text)
        # Only a rehearsal goes on.
        self.assertIn("continue-on-error: ${{ steps.plan.outputs.mode != 'release' }}", text)

    def test_the_release_looks_again_right_before_publishing(self):
        # The signature waits for a person, for days maybe: the lists go on getting old.
        found = steps(job_block("release.yml", "publish"))
        names = [next(l.split("name:", 1)[1].strip() for l in s if "name:" in l) for s in found]
        at = names.index("age of the bundled lists (signed APK, again)")
        self.assertEqual(names[at + 1], "create release")
        text = "\n".join(found[at])
        self.assertIn('python3 -I scripts/check_snapshot_age.py "$RUNNER_TEMP/signed/EgtKorin-$VERSION_NAME.apk"', text)
        self.assertIn("VERSION_NAME: ${{ needs.build.outputs.version_name }}", text)
        self.assertNotIn("continue-on-error", text)
        self.assertNotIn(" if:", text)


if __name__ == "__main__":
    unittest.main()
