#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The job of android.yml that makes the files to try on a phone: what it makes is what the guide says (run here with
smaller files), and it is large enough to be read by pages and small enough to be read at all. It has no more rights than
the rest. The workflow is read as text, as the other workflow tests do."""
import base64
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

from test_workflow_needs import job_block

ROOT = Path(__file__).resolve().parent.parent
BLOCK = "\n".join(job_block("android.yml", "phone-files"))
MIB = 1024 * 1024


def script():
    at = BLOCK.index("<<'EOF'\n") + len("<<'EOF'\n")
    return textwrap.dedent(BLOCK[at:BLOCK.index("\n          EOF\n", at)] + "\n")


class PhoneFiles(unittest.TestCase):
    def test_only_by_hand_and_with_no_secret(self):
        self.assertIn("    if: ${{ github.event_name == 'workflow_dispatch' && !inputs.provider_death_at }}\n", BLOCK)
        self.assertIn("    permissions:\n      contents: read\n", BLOCK)
        self.assertNotIn("secrets.", BLOCK)

    def test_every_file_made_is_uploaded_and_the_folders_as_they_are(self):
        paths = re.findall(r"^          path: \$\{\{ runner\.temp \}\}/phone/(\S+)$", BLOCK, re.M)
        self.assertEqual(["prueba-4gb", "prueba-1gb", "prueba-macro.docx", "hoja-qr.html"], paths)
        self.assertEqual(2, BLOCK.count("          compression-level: 0\n"))
        self.assertEqual(2, BLOCK.count("          archive: false\n"))

    def test_the_two_folders_are_of_a_size_that_is_read_by_pages(self):
        sizes = dict(re.findall(r'\("(prueba-\dgb)", (\d+)\)', script()))
        self.assertIn("os.urandom(10 * 1024 * 1024)", script())
        self.assertTrue(3500 * MIB < int(sizes["prueba-4gb"]) * 10 * MIB < 4096 * MIB - 4 * MIB)
        self.assertTrue(256 * MIB < int(sizes["prueba-1gb"]) * 10 * MIB < 1100 * MIB)

    def test_what_it_makes(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "phone"
            small = script().replace("10 * 1024 * 1024", "10")
            done = subprocess.run([sys.executable, "-I", "-", str(out), str(ROOT / "scripts")], input=small, text=True,
                                  capture_output=True)
            self.assertEqual(0, done.returncode, done.stderr)
            self.assertEqual(400, len(list((out / "prueba-4gb").iterdir())))
            self.assertEqual(100, len(list((out / "prueba-1gb").iterdir())))
            with zipfile.ZipFile(out / "prueba-macro.docx") as doc:
                self.assertIn("word/vbaProject.bin", doc.namelist())
            page = (out / "hoja-qr.html").read_text(encoding="utf-8")
            self.assertNotIn("clave-inventada", page)
            images = [base64.b64decode(b) for b in re.findall(r"base64,([^']+)'", page)]
            self.assertEqual([888, 984], [int.from_bytes(i[16:20], "big") for i in images])


if __name__ == "__main__":
    unittest.main()
