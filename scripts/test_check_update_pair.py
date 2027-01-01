#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Two APKs of one round with the same key, the second installing over the first: whatever would not do so is red."""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_update_pair as cu  # noqa: E402
from test_jdk import steps  # noqa: E402
from test_workflow_needs import job_block  # noqa: E402

LINE = "package: name='%s' versionCode='%s' versionName='0.0.0-prueba.%s' platformBuildVersionName='17'\n"


class Pair(unittest.TestCase):
    def judge(self, older, newer):
        with tempfile.TemporaryDirectory() as d:
            aapt2 = Path(d) / "aapt2"
            aapt2.write_text('#!/bin/sh\n[ "$1 $2" = "dump badging" ] && cat "$3"\n')
            aapt2.chmod(0o755)
            for name, said in (("older", older), ("newer", newer)):
                if said is not None:
                    (Path(d) / name).write_text(said)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cu.main(["--aapt2", str(aapt2), d + "/older", d + "/newer"])
            return code, out.getvalue()

    def test_a_higher_version_of_the_same_app_is_green(self):
        self.assertEqual(0, self.judge(LINE % ("a.b", 9, "1"), LINE % ("a.b", 10, "2"))[0])

    def test_what_would_not_install_over_it_is_red(self):
        newer = LINE % ("a.b", 10, "2")
        for older in (LINE % ("a.b", 10, "1"), LINE % ("a.b", 11, "1"), LINE % ("a.c", 9, "1"), "", "package: name='a.b'\n",
                      LINE % ("a.b", "", "1"), None):
            code, out = self.judge(older, newer)
            self.assertEqual(1, code, older)
            self.assertIn("::error::", out)
        self.assertEqual(1, self.judge(LINE % ("a.b", 9, "1"), "")[0])


class Workflow(unittest.TestCase):
    """The manual input update_from: the prueba APK of an older commit, in the same round and with the same key."""

    def test_both_are_signed_in_one_call_and_compared(self):
        block = steps(job_block("android.yml", "prueba-sign-throwaway"))
        sign = ["\n".join(s) for s in block if any("sign_throwaway.sh" in l for l in s)]
        self.assertEqual(1, len(sign), "two calls would be two keys")
        self.assertIn("scripts/check_update_pair.py", sign[0])
        self.assertIn('"${pairs[@]}"', sign[0])
        uploads = ["\n".join(s) for s in block if any("upload-artifact@" in l for l in s)]
        self.assertEqual(2, len(uploads))
        self.assertIn("        if: ${{ inputs.update_from }}", uploads[1])

    def test_the_older_one_is_built_apart_with_a_lower_version(self):
        block = ["\n".join(s) for s in steps(job_block("android.yml", "prueba"))]
        build = [s for s in block if "git worktree add" in s]
        self.assertEqual(1, len(build))
        self.assertIn("        if: ${{ inputs.update_from }}", build[0])
        self.assertIn("[[ \"$OLD\" =~ ^[0-9a-f]{64}$ ]]", build[0])
        self.assertIn('-Pegtkorin.versionCode="$((RUN_NUMBER - 1))"', build[0])


if __name__ == "__main__":
    unittest.main()
