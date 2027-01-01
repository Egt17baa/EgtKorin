#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_r8_names.py."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_r8_names as cr  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "check_r8_names.py"
APP = "io.github.egt17baa.egtkorin."
KEPT = "".join("%s -> %s:\n    1:2:void step():7:7 -> a\n" % (c, c) for c in cr.CLASSES)
# A lambda of the class inside a class of any name, as R8 writes it.
MERGED = ("%sui.Other$$ExternalSyntheticLambda0 -> e5:\n"
          "# {\"id\":\"sourceFile\",\"fileName\":\"R8$$SyntheticClass\"}\n"
          "    byte $r8$classId -> d\n"
          "    1:4:kotlin.Unit %%s(java.lang.Object):0:0 -> g\n" % APP)


def found(text):
    return cr.findings(text.splitlines())


class NamesTest(unittest.TestCase):
    def test_classes_with_their_names_are_clean(self):
        own = "%sreport.ReportFile$step$1 -> %sreport.ReportFile$step$1:\n" % (APP, APP)
        inside = "    1:2:void %sreport.ReportFile.step$lambda$0():7:7 -> a\n" % APP
        self.assertEqual(found(KEPT + own + inside), [])

    def test_a_lambda_in_a_class_of_any_name_fails(self):
        for name in cr.CLASSES:
            for method in (name + ".step$lambda$0", name + "$Companion.of$lambda$1$0"):
                self.assertEqual(len(found(KEPT + MERGED % method)), 1, method)

    def test_a_class_that_lost_its_name_fails(self):
        for inner in ("$step$1", "$$ExternalSyntheticLambda0"):
            self.assertEqual(len(found(KEPT + "%s%s -> e5:\n" % (cr.CLASSES[0], inner))), 1, inner)

    def test_a_removed_class_has_no_name_to_keep(self):
        self.assertEqual(found(KEPT + cr.CLASSES[0] + "$step$1 -> R8$$REMOVED$$CLASS$$7:\n"), [])

    def test_what_is_not_theirs_is_not_looked_at(self):
        for method in (APP + "report.ReportFileHash.step$lambda$0", APP + "files.Door.step$lambda$0",
                       cr.CLASSES[1] + ".releaseAll"):
            self.assertEqual(found(KEPT + MERGED % method), [], method)

    def test_a_map_without_one_of_the_classes_fails(self):
        for name in cr.CLASSES:
            lines = [line for line in KEPT.splitlines() if not line.startswith(name + " ")]
            self.assertEqual(len(cr.findings(lines)), 1, name)

    def test_exit_codes(self):
        for text, code in ((KEPT, 0), (KEPT + MERGED % (cr.CLASSES[0] + ".step$lambda$0"), 1), ("", 1)):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "mapping.txt"
                path.write_text(text, encoding="utf-8")
                done = subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True, text=True)
                self.assertEqual(done.returncode, code, done.stderr)


if __name__ == "__main__":
    unittest.main()
