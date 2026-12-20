#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The app's texts are the ones counsel read (Plan 5c Task 19, director decisions-7 §103.2(e)): every key of Annex A
of the committed opinion on the checker's texts is in both strings.xml files (but the ones the 19-close brings) and
has, in each language, exactly the Annex's text, letter by letter; every row of the Annex is well formed; and every
key of strings.xml of a family the Annex covers has its row. A string changed or added after the reading is red here
until counsel changes the Annex. Reads the repository's files; standard library only."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OPINION = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-textos-del-comprobador.md"
RES = ROOT / "android" / "app" / "src" / "main" / "res"
SPANISH = RES / "values-es" / "strings.xml"
ENGLISH = RES / "values" / "strings.xml"
# Counsel's text of 2026-12-20 for `fp_report_where` (alerts of phishing and malware, which cannot be allowed there).
REPORT_WHERE = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-fp-report-where-no-permitibles.md"

ANNEX_HEADING = "## Anexo A"
# One row of an Annex table: | `key` | Spanish | English |
ROW = re.compile(r"^\| `([a-z0-9_]+)` \| (.*) \| (.*) \|$")
# A table's header and its separator: the only other table lines the Annex may hold.
HEADER = re.compile(r"^\| Clave \| Español \| Inglés \|$")
SEPARATOR = re.compile(r"^\|(?:\s*:?-+:?\s*\|)+$")
# Director decisions-7 §102: the Annex keys the «19-close» brings to the app (after FP-5a and FP-7); until then they
# may be missing from both files. `shield_detail_no_list_explainer` is optional, then too.
PENDING_19_CLOSE = frozenset({"fp_report_where", "shield_detail_no_list", "module_status_no_list"})
OPTIONAL = frozenset({"shield_detail_no_list_explainer"})
# Review M-1: the families of keys the Annex covers whole. A key of strings.xml with one of these prefixes and no row
# is a text counsel did not read. (`licenses_*` as a whole is not: this Annex reads only the list labels, `kind_`.)
FAMILIES = ("check_", "apps_known_", "files_known_", "licenses_kind_", "lists_phishing_", "fp_")


def annex(text):
    """The rows of Annex A ({key: (spanish, english)}), from its heading to the next level-2 heading or the end."""
    start = text.find("\n" + ANNEX_HEADING)
    if start < 0:
        raise ValueError("no Annex A in the opinion")
    body = text[start + 1:]
    end = body.find("\n## ", len(ANNEX_HEADING))
    rows = {}
    for line in (body if end < 0 else body[:end]).splitlines():
        if not line.startswith("|") or HEADER.match(line) or SEPARATOR.match(line):
            continue
        m = ROW.match(line)
        if m is None:
            raise ValueError("a malformed row in Annex A: %r" % line)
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


def missing(absent):
    """The Annex keys absent from both files that may not be: all but the 19-close's and the optional one."""
    return sorted(set(absent) - PENDING_19_CLOSE - OPTIONAL)


def unread(rows, spanish, english):
    """The keys of strings.xml, in either language, of a family the Annex covers and with no row in it."""
    return sorted(k for k in set(spanish) | set(english) if k.startswith(FAMILIES) and k not in rows)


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

    def test_a_malformed_row_is_refused(self):
        for bad in ("| `Check_run` | Comprobar | Check |", "| `check_run` | Comprobar |", "| check_run | A | B |",
                    "|`check_run`|Comprobar|Check|"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                annex(self.OPINION.replace("| `check_run` | Comprobar | Check |", bad))

    def test_only_the_19_close_keys_may_be_missing(self):
        self.assertEqual(missing(["fp_report_where", "shield_detail_no_list", "module_status_no_list",
                                  "shield_detail_no_list_explainer"]), [])
        self.assertEqual(missing(["check_absent", "fp_report_where"]), ["check_absent"])

    def test_a_key_of_a_covered_family_without_row_is_reported(self):
        rows = {"check_run": ("Comprobar", "Check")}
        es = {"check_run": "Comprobar", "check_new": "Nuevo", "files_known_x": "X", "files_title": "Archivos"}
        en = {"check_run": "Check", "licenses_kind_y": "Y", "licenses_title": "Licences"}
        self.assertEqual(unread(rows, es, en), ["check_new", "files_known_x", "licenses_kind_y"])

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

    def test_every_annex_key_is_in_the_app_but_the_19_close_ones(self):
        # Review M-1: missing is red, but for the keys the 19-close brings (decisions-7 §102), listed until then.
        _, absent, _ = self.result
        self.assertEqual(missing(absent), [])
        if absent:
            print("\nAnnex A keys the 19-close brings, not in strings.xml yet: " + ", ".join(absent))

    def test_every_key_of_a_covered_family_has_its_row(self):
        self.assertEqual(unread(self.rows, self.spanish, self.english), [])


def quoted(text, head):
    """The first quote after `head` (a line «**ES:**» or «**EN:**»), its lines joined by one space."""
    part, quote = text[text.index(head) + len(head):], []
    for line in part.splitlines():
        if line.startswith(">"):
            quote.append(line[2:] if line.startswith("> ") else "")
        elif quote and line.strip():
            break
    return " ".join(" ".join(quote).split())


class ReportWhere(unittest.TestCase):
    """`fp_report_where` is counsel's text of 2026-12-20, word for word, and its Annex row says the same."""

    def test_report_where_is_counsels_text(self):
        text = REPORT_WHERE.read_text(encoding="utf-8")
        spanish = strings(SPANISH.read_text(encoding="utf-8"))
        english = strings(ENGLISH.read_text(encoding="utf-8"))
        self.assertEqual(spanish["fp_report_where"], quoted(text, "**ES:**"))
        self.assertEqual(english["fp_report_where"], quoted(text, "**EN:**"))
        for value in (spanish["fp_report_where"], english["fp_report_where"]):
            self.assertNotIn("permitir", value.lower())
            self.assertNotIn("allow", value.lower())


if __name__ == "__main__":
    unittest.main()
