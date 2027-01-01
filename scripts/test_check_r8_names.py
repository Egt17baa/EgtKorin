#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_r8_names.py."""
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_r8_names as cr  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/check_r8_names.py"
APP = "io.github.egt17baa.egtkorin."
REPORT = APP + "report."
THERE = ("ComposableSingletons", "ForeignText", "ForgetReportsKt", "KeptDocuments", "Report", "ReportActions",
         "ReportFile", "ReportFileKt", "ReportReaderKt", "ReportSaver", "ReportScreenKt")
KEPT = "".join("%s%s -> %s%s:\n    1:2:void step():7:7 -> a\n" % (REPORT, c, REPORT, c) for c in THERE)
# A method of the package inside a class of any name, as R8 writes it.
MERGED = ("%sui.Other$$ExternalSyntheticLambda0 -> e5:\n"
          "# {\"id\":\"sourceFile\",\"fileName\":\"R8$$SyntheticClass\"}\n"
          "    byte $r8$classId -> d\n"
          "    1:4:kotlin.Unit %s%%s(java.lang.Object):0:0 -> g\n" % (APP, REPORT))


def a_map(body):
    """[body] under the heading that R8 gives a map."""
    digest = hashlib.sha256(body.encode()).hexdigest()
    return "# compiler: R8\n# pg_map_id: %s\n# pg_map_hash: SHA-256 %s\n%s" % (digest, digest, body)


def found(body):
    return cr.findings(a_map(body))


class NamesTest(unittest.TestCase):
    def test_classes_with_their_names_are_clean(self):
        own = "%sReportFile$step$1 -> %sReportFile$step$1:\n" % (REPORT, REPORT)
        inside = "    1:2:void %sReportFile.step$lambda$0():7:7 -> a\n" % REPORT
        self.assertEqual(found(KEPT + own + inside), [])

    def test_a_lambda_in_a_class_of_any_name_fails(self):
        for name in ("ReportFile", "KeptDocuments", "ReportSaver", "ReportFileHash", "ReportReader", "NewOne"):
            for method in (".step$lambda$0", "$Companion.of$lambda$1$0", "Kt.step$lambda$0"):
                if name + method == "ReportReaderKt.step$lambda$0":
                    continue
                self.assertEqual(len(found(KEPT + MERGED % (name + method))), 1, name + method)

    def test_any_method_of_a_class_that_calls_a_provider_fails(self):
        for method in ("ReportFile.sizeOf", "ReportFile$sizeOf$1.invoke", "ReportFileKt.syncUnlessPipe",
                       "KeptDocuments.releaseAll", "ReportSaver.<init>"):
            self.assertEqual(len(found(KEPT + MERGED % method)), 1, method)

    def test_what_the_start_of_the_app_has_inside_is_allowed_by_name(self):
        start = "%sEgtKorinApplication -> %sEgtKorinApplication:\n" % (APP, APP)
        line = "    1:4:void %s%s(android.net.Uri):35:35 -> onCreate\n"
        for method, lines in (("<init>", 0), ("release", 0), ("releaseAll", 0), ("keep", 1), ("release$lambda$0", 1)):
            self.assertEqual(len(found(KEPT + start + line % (REPORT, "KeptDocuments." + method))), lines, method)
        self.assertEqual(len(found(KEPT + start + line % (REPORT, "ReportFile.release"))), 1)

    def test_a_class_that_lost_its_name_fails(self):
        for name in ("ReportFile$step$1", "ReportFileKt$$ExternalSyntheticLambda0", "ReportReader$hash$1", "NewOne"):
            self.assertEqual(len(found(KEPT + "%s%s -> e5:\n" % (REPORT, name))), 1, name)

    def test_a_removed_class_has_no_name_to_keep(self):
        self.assertEqual(found(KEPT + REPORT + "ReportFile$step$1 -> R8$$REMOVED$$CLASS$$7:\n"), [])

    def test_what_never_runs_inside_a_provider_is_not_looked_at(self):
        for method in ("ReportScreenKt.ReportScreen$lambda$3", "ForeignText$Companion.of$lambda$0", "ReportEnd.getSaved"):
            self.assertEqual(found(KEPT + MERGED % method), [], method)
        self.assertEqual(found(KEPT + "%sReportScreenKt$$ExternalSyntheticLambda15 -> qr2:\n" % REPORT), [])
        self.assertEqual(found(KEPT + (MERGED % "x").replace(REPORT + "x", APP + "files.Door.step$lambda$0")), [])

    def test_members_are_read_whatever_their_indentation(self):
        bad = MERGED % "ReportFile.step$lambda$0"
        for indent in ("\t", " ", "  \t"):
            self.assertEqual(len(found((KEPT + bad).replace("    ", indent))), 1, repr(indent))

    def test_a_map_without_one_of_the_classes_fails(self):
        for name in THERE:
            lines = [line for line in KEPT.splitlines(True) if not line.startswith(REPORT + name + " ")]
            self.assertEqual(len(found("".join(lines))), 1, name)

    def test_a_map_cut_short_fails(self):
        text = a_map(KEPT + MERGED % "ReportEnd.getSaved")
        self.assertEqual(cr.findings(text), [])
        for cut in (1, 30, len(MERGED)):
            self.assertEqual(cr.findings(text[:-cut]), ["the map is not whole"], cut)
        self.assertEqual(cr.findings(KEPT), ["the map is not whole"])

    def test_a_new_lambda_of_the_classes_of_the_list_fails(self):
        for method in ("ReportReaderKt.z$lambda$9", "ReportActions.q$lambda$9", "ReportScreenKt.ReportScreen$lambda$99",
                       "ReportScreenKt$Seen$1$1.invokeSuspend$lambda$0"):
            self.assertEqual(len(found(KEPT + MERGED % method)), 1, method)
        # Compose numbers these, so they are counted.
        one = "ComposableSingletons$ReportScreenKt._get_lambda_%d_$lambda$0"
        for count, lines in ((2, 0), (3, 1)):
            body = "".join(MERGED % (one % number) for number in (7, 88, 999)[:count])
            self.assertEqual(len(found(KEPT + body + MERGED % (one % 7))), lines, count)

    def test_only_what_r8_makes_for_a_lambda_of_the_list_may_lose_its_name(self):
        for name in ("ReportScreenKt$Seen$1$1", "ReportReaderKt", "ReportActions$new$1"):
            self.assertEqual(len(found(KEPT + "%s%s -> e5:\n" % (REPORT, name))), 1, name)

    def test_exit_codes(self):
        for text, code in ((a_map(KEPT), 0), (a_map(KEPT + MERGED % "ReportFileKt.sizeIn$lambda$0"), 1), ("", 1)):
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "mapping.txt"
                path.write_text(text, encoding="utf-8")
                done = subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True, text=True)
                self.assertEqual(done.returncode, code, done.stderr)


if __name__ == "__main__":
    unittest.main()
