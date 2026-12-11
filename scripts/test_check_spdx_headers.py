#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_spdx_headers as csh  # noqa: E402

C = csh.COPYRIGHT
GOOD_KT = "// SPDX-License-Identifier: GPL-3.0-only\n// %s\npackage x\n" % C


class ProblemsTest(unittest.TestCase):
    def test_gpl_header_with_copyright_line_passes(self):
        self.assertEqual(csh.problems("a/B.kt", GOOD_KT), [])
        self.assertEqual(csh.problems("s.py", "#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-3.0-only\n"
                                               "# %s\n" % C), [])
        self.assertEqual(csh.problems("r.xml", "<?xml version=\"1.0\"?>\n<!-- SPDX-License-Identifier: GPL-3.0-only"
                                               " -->\n<!-- %s -->\n" % C), [])

    def test_apache_header_fails(self):
        self.assertTrue(csh.problems("a/B.kt", "// SPDX-License-Identifier: Apache-2.0\npackage x\n"))

    def test_other_gpl_spellings_fail(self):
        for lic in ("GPL-3.0", "GPL-3.0-or-later", "GPL-3.0+"):
            self.assertTrue(csh.problems("a.rs", "// SPDX-License-Identifier: %s\n// %s\n" % (lic, C)), lic)

    def test_missing_or_wrong_copyright_line_fails(self):
        self.assertTrue(csh.problems("a.rs", "// SPDX-License-Identifier: GPL-3.0-only\nfn main() {}\n"))
        self.assertTrue(csh.problems("a.rs", "// SPDX-License-Identifier: GPL-3.0-only\n# %s\n" % C))

    def test_source_file_without_header_fails_other_files_pass(self):
        self.assertTrue(csh.problems("a/B.kt", "package x\n"))
        self.assertEqual(csh.problems("docs/x.md", "# Title\n"), [])

    def test_header_after_line_three_does_not_count(self):
        self.assertTrue(csh.problems("a.sh", "#!/bin/sh\n#\n#\n# SPDX-License-Identifier: GPL-3.0-only\n"))

    def test_own_data_keeps_apache(self):
        self.assertEqual(csh.problems("data/hashes-allow.txt", "# SPDX-License-Identifier: Apache-2.0\n# x\n"), [])
        self.assertTrue(csh.problems("data/hashes-allow.txt", "# SPDX-License-Identifier: GPL-3.0-only\n# %s\n" % C))

    def test_gradle_files_are_left_alone(self):
        self.assertEqual(csh.problems("android/gradlew", "#!/bin/sh\n# SPDX-License-Identifier: Apache-2.0\n"), [])


class MainTest(unittest.TestCase):
    def test_repository_passes(self):
        self.assertEqual(csh.main([]), 0)

    def test_a_late_apache_file_fails(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            (Path(d) / "ok.kt").write_text(GOOD_KT)
            (Path(d) / "late.kt").write_text("// SPDX-License-Identifier: Apache-2.0\npackage x\n")
            subprocess.run(["git", "-C", d, "add", "."], check=True)
            self.assertEqual(csh.main([d]), 1)
            (Path(d) / "late.kt").write_text(GOOD_KT)
            self.assertEqual(csh.main([d]), 0)


if __name__ == "__main__":
    unittest.main()
