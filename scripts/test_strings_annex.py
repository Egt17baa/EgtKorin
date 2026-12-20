#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The app's texts are the ones counsel read (Plan 5c Task 19, director decisions-7 §103.2(e)): every key of Annex A
of the committed opinion on the checker's texts that is in both strings.xml files has, in each language, exactly the
Annex's text, letter by letter. A string changed after the reading is red here until counsel changes the Annex.
Reads the repository's files; standard library only."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OPINION = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-textos-del-comprobador.md"
RES = ROOT / "android" / "app" / "src" / "main" / "res"
SPANISH = RES / "values-es" / "strings.xml"
ENGLISH = RES / "values" / "strings.xml"

ANNEX_HEADING = "## Anexo A"
# One row of an Annex table: | `key` | Spanish | English |
ROW = re.compile(r"^\| `([a-z0-9_]+)` \| (.*) \| (.*) \|$")


def annex(text):
    """The rows of Annex A ({key: (spanish, english)}), from its heading to the next level-2 heading or the end."""
    start = text.find("\n" + ANNEX_HEADING)
    if start < 0:
        raise ValueError("no Annex A in the opinion")
    body = text[start + 1:]
    end = body.find("\n## ", len(ANNEX_HEADING))
    rows = {}
    for line in (body if end < 0 else body[:end]).splitlines():
        m = ROW.match(line)
        if m is None:
            continue
        key, spanish, english = m.groups()
        if key in rows:
            raise ValueError("key %s twice in Annex A" % key)
        rows[key] = (spanish, english)
    if not rows:
        raise ValueError("Annex A has no rows")
    return rows


def strings(xml_text):
    """{name: value} of the `<string>` elements, as aapt reads them (`\\'` is an apostrophe)."""
    root = ET.fromstring(xml_text)
    return {e.get("name"): "".join(e.itertext()).replace("\\'", "'") for e in root.iter("string")}


def compare(rows, spanish, english):
    """(differences, keys of the Annex in neither file, keys in only one file)."""
    differences, absent, one_sided = [], [], []
    for key, (es, en) in sorted(rows.items()):
        if key not in spanish and key not in english:
            absent.append(key)
            continue
        if key not in spanish or key not in english:
            one_sided.append(key)
            continue
        if spanish[key] != es:
            differences.append("values-es/%s: %r is not the Annex's %r" % (key, spanish[key], es))
        if english[key] != en:
            differences.append("values/%s: %r is not the Annex's %r" % (key, english[key], en))
    return differences, absent, one_sided


class Compare(unittest.TestCase):
    """The comparison itself, on small texts."""

    OPINION = "\n".join([
        "# Dictamen", "", "| `check_x` | No va | Not here |", "",
        "## Anexo A. Textos leídos", "", "### A.1", "", "| Clave | Español | Inglés |", "|---|---|---|",
        "| `check_run` | Comprobar | Check |", "| `check_level_no_match_detail` | De fiar. | EgtKorin's lists. |",
        "| `check_absent` | Falta | Missing |", "", "## Notas", "| `check_after` | Después | After |",
    ])

    def test_annex_reads_only_its_own_tables(self):
        rows = annex(self.OPINION)
        self.assertEqual(sorted(rows), ["check_absent", "check_level_no_match_detail", "check_run"])
        self.assertEqual(rows["check_run"], ("Comprobar", "Check"))

    def test_apostrophe_is_unescaped_and_letters_compared(self):
        rows = annex(self.OPINION)
        es = strings('<resources><string name="check_run">Comprobar</string>'
                     '<string name="check_level_no_match_detail">De fiar.</string></resources>')
        en = strings('<resources><string name="check_run">Check</string>'
                     '<string name="check_level_no_match_detail">EgtKorin\\\'s lists.</string></resources>')
        self.assertEqual(compare(rows, es, en), ([], ["check_absent"], []))
        en["check_run"] = "Check "
        differences, _, _ = compare(rows, es, en)
        self.assertEqual(len(differences), 1)
        self.assertIn("values/check_run", differences[0])

    def test_a_key_in_one_language_only_is_reported(self):
        rows = {"check_run": ("Comprobar", "Check")}
        self.assertEqual(compare(rows, {"check_run": "Comprobar"}, {}), ([], [], ["check_run"]))

    def test_an_opinion_without_annex_or_rows_is_refused(self):
        with self.assertRaises(ValueError):
            annex("# Dictamen\n\n| `check_run` | Comprobar | Check |\n")
        with self.assertRaises(ValueError):
            annex("# Dictamen\n\n## Anexo A\n\nNada.\n")


class Annex(unittest.TestCase):
    """The repository's strings against the committed opinion."""

    @classmethod
    def setUpClass(cls):
        if not OPINION.is_file():
            raise AssertionError("missing %s: the authority of the texts (decisions-7 §103.2(e))" % OPINION)
        cls.rows = annex(OPINION.read_text(encoding="utf-8"))
        cls.spanish = strings(SPANISH.read_text(encoding="utf-8"))
        cls.english = strings(ENGLISH.read_text(encoding="utf-8"))
        cls.result = compare(cls.rows, cls.spanish, cls.english)

    def test_every_key_in_both_files_has_the_annex_text(self):
        differences, _, _ = self.result
        self.assertEqual(differences, [])

    def test_no_annex_key_is_in_one_language_only(self):
        _, _, one_sided = self.result
        self.assertEqual(one_sided, [])

    def test_annex_keys_not_in_the_app_are_listed(self):
        # Listed, not failed (decisions-7 §103.2(e)): at the 19-close every `check_*` key must be in the app.
        _, absent, _ = self.result
        if absent:
            print("\nAnnex A keys not in strings.xml yet: " + ", ".join(absent))
        self.assertGreater(len(self.rows) - len(absent), 0, "no Annex key is in the app")


if __name__ == "__main__":
    unittest.main()
