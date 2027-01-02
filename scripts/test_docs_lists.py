#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Checks on lists kept in the docs: the manual-check list of `docs/android.md` has its nine Plan 5b lines, and the
pendientes file of Plan 5b holds every parked row of the final review's three triage tables; and the legal register
keeps out what the round-3 texts and an earlier decision keep out (unpublished opinions, a human promise in §4.7); and
the runbook of the false-positive channel (Plan 5c Task FP-5d) carries counsel's texts word for word; and the legal notice
and the privacy policy are there in both languages, say what they must, and have no gap left once the gate closes them."""
import datetime
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_version  # noqa: E402
from test_data_files import echap_open_conditions, echap_victim_safety_open, flat, legal_section  # noqa: E402  (functions only: no test class)

ROOT = Path(__file__).resolve().parent.parent
ANDROID = ROOT / "docs" / "android.md"
PENDIENTES = ROOT / "docs" / "superpowers" / "plans" / "2026-12-17-pendientes-plan-5b.md"
PENDIENTES_5C = ROOT / "docs" / "superpowers" / "plans" / "2026-12-19-pendientes-plan-5c.md"

# The nine lines of Plan 5b Task 29 Step 3 (final review of Plan 5b, CI I2): each key opens a bullet of the list.
MANUAL_LINES = (
    "Rutas reales de WhatsApp, Telegram y Signal",
    "Tarjeta SD real",
    "Arranque tras reiniciar en varios fabricantes",
    "Batería de la vigilancia en un día normal",
    "CRY-017, intents implícitos del sistema",
    "CRY-020, toque sobre «Confío en esta app»",
    "Proceso aislado en un móvil arm64 real",
    "Velocidad y batería del análisis completo de archivos",
    "Desenlazar mata el proceso aislado en un móvil real",
)


def manual_list(text):
    """The bullets of «Comprobaciones manuales pendientes» (up to the next heading), as {bullet start: bullet text}."""
    _, sep, rest = text.partition("#### Comprobaciones manuales pendientes")
    if not sep:
        raise AssertionError("no «Comprobaciones manuales pendientes» section")
    body = re.split(r"^#{1,4} ", rest, maxsplit=1, flags=re.M)[0]
    bullets = re.split(r"^- ", body, flags=re.M)[1:]
    return [" ".join(b.split()) for b in bullets]


def missing_lines(text):
    bullets = manual_list(text)
    out = []
    for key in MANUAL_LINES:
        hits = [b for b in bullets if b.startswith(f"**{key}")]
        # Each line says what to do and what must be seen.
        if len(hits) != 1 or "→" not in hits[0]:
            out.append(key)
    return out


def without_result(text):
    """The rows of the list (but the struck ones) that do not end with their result, as docs/android.md says to write it."""
    end = re.compile(r"\*\*Resultado \((\d{4}-\d\d-\d\d)\):\*\* (?:móvil|emulador, `[^`]+`|límite): [^*]+$")
    out = []
    for row in manual_list(text):
        found = end.search(row)
        try:
            good = found and datetime.date.fromisoformat(found.group(1))
        except ValueError:
            good = False
        if not good and not row.startswith("~~"):
            out.append(row[:60])
    return out


class ManualChecklist(unittest.TestCase):
    def test_no_row_is_without_result_once_the_gate_is_closed(self):
        if gate_item("P6-06")["closed"]:
            self.assertEqual([], without_result(ANDROID.read_text(encoding="utf-8")))

    def test_self_test_sees_a_row_without_result(self):
        head, tail = "#### Comprobaciones manuales pendientes\n\n- ~~**Vieja** → x~~\n- **Una** → ver", "\n\n### Otra\n"
        for result in ("móvil: se ve.", "emulador, `una_prueba`: verde.", "límite: no se ha visto\n  en un móvil real."):
            self.assertEqual([], without_result(head + ". **Resultado (2027-02-01):** " + result + tail))
        for bad in ("", ". **Resultado (2027-02-31):** móvil: se ve.", ". **Resultado:** móvil: se ve.", ". **Resultado (2027-02-01):** móvil",
                    ". **Resultado (2027-02-01):** emulador: verde.", ". **Resultado (2027-02-01):** no lo sé: x."):
            self.assertEqual(["**Una** → ver" + bad[:47]], without_result(head + bad + tail), bad)

    def test_the_document_says_how_to_write_a_result(self):
        self.assertIn("**Resultado (AAAA-MM-DD):**", ANDROID.read_text(encoding="utf-8"))

    def test_all_nine_lines_present(self):
        self.assertEqual([], missing_lines(ANDROID.read_text(encoding="utf-8")))

    def test_pointers_to_the_list_name_a_row_that_exists(self):
        text = ANDROID.read_text(encoding="utf-8")
        for needle in ("fila «Velocidad y batería del análisis completo de archivos»",
                       "fila «CRY-020, toque sobre Confío en esta app»"):
            self.assertEqual(1, text.count(needle), needle)

    def test_self_test_detects_a_missing_or_struck_line(self):
        sample = "#### Comprobaciones manuales pendientes\n\n" + "".join(
            f"- **{k}** (x): hacer → ver.\n" for k in MANUAL_LINES) + "\n### Otra\n"
        self.assertEqual([], missing_lines(sample))
        self.assertEqual([MANUAL_LINES[1]], missing_lines(sample.replace("**Tarjeta SD real**", "**Otra**")))
        self.assertEqual([MANUAL_LINES[2]], missing_lines(sample.replace("**Arranque", "~~**Arranque", 1)))
        self.assertEqual([MANUAL_LINES[0]], missing_lines(sample.replace("hacer → ver", "hacer", 1)))
        beyond = sample.replace("\n### Otra\n", "\n### Otra\n- **" + MANUAL_LINES[0] + "** → x\n")
        self.assertEqual([], missing_lines(beyond))
        with self.assertRaises(AssertionError):
            missing_lines("sin sección")


# Every parked id of the three triage tables of the final review (CI, core, Android), plus the
# project's parked items. Written from the tables, not from the file under test.
HOMES = ("Plan 5c", "Plan (ii)", "Plan 6", "plan del aviso legal", "titular", "FIX-IN-5B (final wave)",
         "Cerrado",
         # B-7 blocks the 5b close; its rows live in the b7-saveas round
         "FIX-IN-5B (ronda B-7")
EXPECTED_IDS = (
    # the project's parked items
    ["P6-0%d" % n for n in range(1, 8)] + ["5C-01", "5C-02", "II-01", "II-02", "LEG-01"]
    # CI table: the CAN-WAIT and MUST rows with a home, and the new minors parked from the review
    + ["CI-P%02d" % n for n in range(1, 19) if n != 2] + ["CI-N%d" % n for n in range(3, 6)]
    # core table: every CAN-WAIT row (the numbers are the table's own rows)
    + ["CORE-P%02d" % n for n in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 20, 21, 22, 24, 25, 26, 27, 28, 30)]
    + ["CORE-N1", "CORE-N2"]
    # android table: its CAN-WAIT rows in order, plus the new minors parked from the review
    + ["AND-P%02d" % n for n in range(1, 27)] + ["AND-N1", "AND-N2", "AND-N3", "AND-N4"]
    # re-triage of 2026-12-17: the two untracked minors of Task 17+18
    + ["T1718-M2", "T1718-M7"]
    # every Minor of the 2026-12-17 audits (section 7 of the file): stale trust, silent stop and cost, verdict seam,
    # general CI/lists/legal, general Android, general core
    + ["AST-M%d" % n for n in range(1, 7)]
    + ["ASS-C5", "ASS-C6", "ASS-D5", "ASS-D6", "ASS-D7", "ASS-K2", "ASS-K3"]
    + ["AVS-M%d" % n for n in range(1, 11)]
    + ["GCI-M%d" % n for n in range(1, 8)]
    + ["GAN-M%d" % n for n in range(1, 11)]
    + ["GCO-M%d" % n for n in range(1, 7)]
    # review of the final-wave CI lane: its parked minor
    + ["RCI-M7"]
    # reviews of the final-wave engine and Android C lanes (engine m1-m7 and its accepted limit,
    # Android C M7): section 8 of the file
    + ["REN-M%d" % n for n in range(1, 8)] + ["REN-L1", "RAC-M7"]
    # re-review 3 of the final-wave CI lane: build.out is not signed
    + ["RCI3-M1"]
    # closing round (F4 M-6): the limit of the watch after Android closes the app and the rows parked in section 10 of
    # the file
    + ["R-116", "DNH-I1", "DNH-I2"] + ["DNH-M%d" % n for n in range(1, 8)]
    + ["TRK-M1", "TRK-M2", "DAP-N6", "DAP-M1", "GZIP-P1"]
    # lane B review: the two texts that go back to the lawyer
    + ["LEG-M3", "LEG-G2", "GAP1-M1", "GAP1-M2", "B7-M2", "B7-M3", "B7-N1"]
    # lawyer packet gaps: the nine Minors of the 2026-12-12 opinion never applied and
    # files_issue_manifest (§5.3), parked to the final legal batch in section 11 of the file
    + ["DIC-M%d" % n for n in (1, 2, 3, 4, 5, 6, 8, 9, 10)] + ["LEG-S53"]
    # orders table: orders with no commit and no row, section 12 of the file
    + ["ORD-1703", "ORD-1904", "ORD-4405", "ORD-4605"]
    # B-1: the privacy policy carries the README's two corrections before V1, section 13
    + ["PRIV-1"]
)
# Re-triage of 2026-12-17: rows raised to Important and fixed in the final wave, and rows closed by code in the tree.
# None is left in the final wave: the 15 «FIX-IN-5B (final wave)» rows are Cerrado (2026-12-19).
FIX_IN_5B = ()
# Review of the final-wave CI lane, I-2 (invariant #1): audit minors raised to Important and fixed
# by the lane named in the row; all four are Cerrado now (see FINAL_WAVE_CLOSED), so none is left to name here.
RAISED = {}
# Rows whose fix is in the tree: the home names the commit and the test that proves it.
FINAL_WAVE_CLOSED = (
    # Important (invariant breaches): the home stays Cerrado, never parked
    "AND-P03", "AND-P11", "AND-P12", "CORE-P25", "GAN-M1", "GAN-M2", "GAN-M3", "AST-M5",
    # Minor
    "AST-M1", "AST-M2", "GCI-M7", "GCO-M1", "GCO-M2", "GCO-M3", "GCO-M5",
)
IMPORTANT_CLOSED = ("AND-P03", "AND-P11", "AND-P12", "CORE-P25", "GAN-M1", "GAN-M2", "GAN-M3", "AST-M5")
CLOSED = ("AND-P08", "CORE-P05", "P6-07", "DNH-M3", "DIC-M3") + tuple(FINAL_WAVE_CLOSED)
# B-7 blocked the 5b close; these rows were fixed in the b7-saveas round and are now closed.
B7 = ("DNH-M3", "DIC-M3")


def rows(text):
    """{id: home column} for every table row of the pendientes file."""
    out = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("| ") else []
        if len(cells) == 4 and re.fullmatch(r"[A-Z0-9]+-[A-Z]?\d+", cells[0]):
            if cells[0] in out:
                raise AssertionError("duplicate id " + cells[0])
            out[cells[0]] = cells[3]
    return out


def problems(text, expected=EXPECTED_IDS, conditions=()):
    found = rows(text)
    out = ["missing id " + i for i in expected if i not in found]
    out += ["id %s has no home (last column: %r)" % (i, h) for i, h in found.items()
            if not h.startswith(HOMES)]
    out += ["id %s has a date not filled in" % i for i, h in found.items() if "AAAA-MM-DD" in h]
    flat_text = flat(text)
    out += ["missing Echap condition: " + c[:50] for c in conditions if flat(c)[:60] not in flat_text]
    return out


# Re-review n2: the fallback of section 7 («si alguna no llega, vuelve aquí con casa Plan 6») is for Minor rows only.
FALLBACK_RULE = ("Una fila **Important** no vuelve al Plan 6 por esa regla: solo se aparca con la decisión "
                 "«ACEPTADO» del titular anotada en la fila")


def important_rows(text):
    """{id: home} for every table row whose «Qué» cell starts with **Important**."""
    out = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("| ") else []
        if len(cells) == 4 and cells[1].startswith("**Important**"):
            out[cells[0]] = cells[3]
    return out


def parked_important(text):
    """Ids of Important rows whose home is neither the final wave nor Cerrado and that record no «ACEPTADO»."""
    return [i for i, home in important_rows(text).items()
            if not home.startswith(("FIX-IN-5B (final wave)", "Cerrado")) and "ACEPTADO" not in home]


class PendientesPlan5c(unittest.TestCase):
    """Plan 5c Task 25 Step 4: every parked row has a home, and the rows the 5b left to this plan are closed."""
    HOMES_5C = ("V1", "D1", "Plan (ii)", "Plan 6", "titular")

    def setUp(self):
        self.text = PENDIENTES_5C.read_text(encoding="utf-8")

    def test_every_row_has_a_home(self):
        found = {m[0]: m[1] for m in re.findall(r"^\| (5CP-\d+) \|.*\| ([^|]+) \|$", self.text, re.M)}
        self.assertEqual(len(re.findall(r"^\| 5CP-", self.text, re.M)), len(found))
        self.assertGreaterEqual(len(found), 13)
        self.assertEqual({}, {i: h for i, h in found.items() if not h.startswith(self.HOMES_5C)})

    def test_every_gate_id_it_names_is_in_the_gate(self):
        named = re.findall(r"puerta `([A-Z0-9-]+)`", self.text)
        self.assertEqual(12, len(named))
        self.assertEqual(len(named), len(set(named)))
        gate = (ROOT / "docs" / "release-gate.toml").read_text(encoding="utf-8")
        self.assertEqual([], [i for i in named if 'id = "%s"' % i not in gate])

    def test_every_gate_item_of_plan_5c_points_at_its_row(self):
        # Both ways: the row names the gate item, and the `source` of that item names the row.
        for row, item in re.findall(r"^\| (5CP-\d+) \|.*puerta `([A-Z0-9-]+)`", self.text, re.M):
            self.assertEqual("docs/superpowers/plans/%s (%s)" % (PENDIENTES_5C.name, row), gate_item(item)["source"])

    def test_every_file_a_gate_source_names_exists(self):
        import tomllib
        items = tomllib.loads((ROOT / "docs" / "release-gate.toml").read_text(encoding="utf-8"))["item"]
        named = {Path(n).name for it in items for n in re.findall(r"[\w./-]+\.md\b", it["source"])}
        self.assertGreaterEqual(len(named), 5)
        self.assertEqual([], sorted(n for n in named if not list((ROOT / "docs").rglob(n))))

    def test_no_row_waits_for_plan_5c(self):
        found = rows(PENDIENTES.read_text(encoding="utf-8"))
        self.assertEqual([], [i for i, h in found.items() if h.startswith("Plan 5c")])


class PendientesPlan5b(unittest.TestCase):
    def test_every_parked_id_is_listed_with_a_home(self):
        self.assertEqual([], problems(PENDIENTES.read_text(encoding="utf-8")))

    def test_retriage_homes(self):
        found = rows(PENDIENTES.read_text(encoding="utf-8"))
        for i in FIX_IN_5B:
            self.assertTrue(found[i].startswith("FIX-IN-5B (final wave)"), (i, found[i]))
        for i in CLOSED:
            self.assertTrue(found[i].startswith("Cerrado"), (i, found[i]))
        # A row closed in the final wave names its commit and its test; none is left waiting.
        for i in FINAL_WAVE_CLOSED:
            self.assertRegex(found[i], r"^Cerrado \(2026-12-19: [0-9a-f]{7}.*; prueba .+\)$", i)
        self.assertEqual([], sorted(i for i, h in found.items() if h.startswith("FIX-IN-5B (final wave)")))
        # Every test a closed row cites exists in the tree (review-trace-fix-in-5b: a typo must not pass as proof).
        sources = "\n".join(f.read_text(encoding="utf-8", errors="replace") for d in ("android", "core", "scripts")
                            for f in (ROOT / d).rglob("*") if f.suffix in (".kt", ".rs", ".py") and f.is_file())
        for i in FINAL_WAVE_CLOSED:
            cited = re.findall(r"`([^`]+)`", found[i].split("prueba", 1)[1])
            self.assertTrue(cited, i)
            for name in cited:
                self.assertTrue(re.split(r"\.|::", name)[-1] in sources, (i, name))
        self.assertEqual([], sorted(i for i, h in found.items() if h.startswith("FIX-IN-5B (ronda B-7")))
        for i in B7:
            self.assertIn("b7-saveas", found[i], i)

    def test_invariant_rulings_raise_audit_minors(self):
        text = PENDIENTES.read_text(encoding="utf-8")
        found = rows(text)
        for i in IMPORTANT_CLOSED:
            self.assertTrue(found[i].startswith("Cerrado"), (i, found[i]))
            line = next(l for l in text.splitlines() if l.startswith("| %s |" % i))
            self.assertTrue(line.split("|")[2].strip().startswith("**Important**"), line)

    def test_important_rows_are_never_parked_without_an_owner_ruling(self):
        # Re-review n2: an Important row (an invariant breach) cannot fall back to a later plan in silence. Its home
        # is the final wave or Cerrado, unless the row records the owner's ruling «ACEPTADO».
        text = PENDIENTES.read_text(encoding="utf-8")
        important = important_rows(text)
        self.assertTrue(set(RAISED) | set(FIX_IN_5B) | set(IMPORTANT_CLOSED) <= set(important), important)
        self.assertEqual([], parked_important(text))
        self.assertIn(FALLBACK_RULE, flat(text))

    def test_self_test_parked_important(self):
        row = "| X-M1 | **Important** — x | y | %s |\n"
        self.assertEqual([], parked_important(row % "FIX-IN-5B (final wave)"))
        self.assertEqual([], parked_important(row % "Cerrado (commit z)"))
        self.assertEqual(["X-M1"], parked_important(row % "Plan 6"))
        self.assertEqual([], parked_important(row % "Plan 6 (ACEPTADO por el titular el 2027-01-02: motivo)"))
        self.assertEqual([], parked_important("| X-M1 | Minor — x | y | Plan 6 |\n"))

    def test_every_echap_open_condition_is_copied(self):
        conditions = echap_open_conditions()
        self.assertEqual(len(conditions), 3 if echap_victim_safety_open() else 2)
        self.assertEqual([], problems(PENDIENTES.read_text(encoding="utf-8"), expected=(), conditions=conditions))

    def test_the_card_names_the_file(self):
        card = (ROOT / "docs" / "legal" / "fuentes-de-datos.md").read_text(encoding="utf-8")
        self.assertIn("docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md", card)
        self.assertNotIn("aún no\n  existe", card)
        self.assertNotIn("aún no existe", flat(card))

    def test_self_test_detects_gaps(self):
        good = "".join("| %s | x | y | Plan 6 |\n" % i for i in EXPECTED_IDS)
        self.assertEqual([], problems(good))
        self.assertEqual(["missing id CI-P01"], problems(good.replace("| CI-P01 |", "| CI-PXX |")))
        self.assertEqual(1, len(problems(good.replace("| AND-N1 | x | y | Plan 6 |", "| AND-N1 | x | y | luego |"))))
        self.assertEqual(["id CI-P01 has a date not filled in"], problems(
            good.replace("| CI-P01 | x | y | Plan 6 |", "| CI-P01 | x | y | Cerrado (AAAA-MM-DD: hecho) |")))
        self.assertEqual(1, len(problems(good, conditions=["(z) una condición que no está"])))
        with self.assertRaises(AssertionError):
            problems(good + "| CI-P01 | x | y | Plan 6 |\n")


# These opinions name third parties with a judgement and are never committed, whole
# or redacted; their conclusions and conditions are in docs/legal/fuentes-de-datos.md §10. They are matched by file
# name and by the SHA-256 of the private originals (hard-coded here, so the test never needs .superpowers/).
UNPUBLISHED_OPINION_PATTERNS = ("*c02-tres-fuentes*", "*c02-ronda2*", "*residuo-tranco*",
                                "*phishing-database-reverificacion*", "*revision-fuentes-2026-12-20*",
                                "*fuentes-mit-apache*", "*revision-fuentes-por-licencia*",
                                "*2026-12-11-ampliacion-de-fuentes*", "*c02-ronda3*", "*busqueda-marca-egtkorin*")
UNPUBLISHED_OPINION_SHA256 = frozenset({
    "386a2cef72dbbc8d910d750b6ec1092699cf3f7ad98578b77a3b8079fabacd74",  # dictamen-c02-tres-fuentes.md
    "24749d0f6aa85da92e109bc758f41263e7b1a838f3826a29178f4728cd5094fc",  # dictamen-c02-ronda2.md
    "260b2775020e9d04d8c58a817229bab88ea75f9f3c498c9c261befca852620c0",  # dictamen-residuo-tranco.md
    # «Reverificación: Phishing.Database como fuente de EgtKorin» (2026-12-06), out of the tree on 2026-12-20
    "4ad489bb0d4112782256f3d8ebfdce17796d9d06cb42062fbb05d7170365186c",
    # «Revisión del "Dictamen sobre las fuentes de datos de EgtKorin"» (2026-12-20), frozen at this hash; an addendum
    # is a new private file with its own row in §10.7
    "e471e0baed189de53251e7437971def6d366f844b2364dce7847376ec1c6cade",
    # out of the tree on 2026-12-22: the titles of their rows in §10.7, in the same order
    "f96d85f8dde117ab2a0a4f3a29aab19e471bc73743714741332ade36e1943b48",
    "1c64f6d944e2bad06dfea51d938c801a5447a68af2719a3c7bc652fe612923c9",
    "6c3c270122dc126e43164530202c181bdf455f61a9dcc0e76e7bc291e3e86d32",
    "5f4b9a6e15d26468ca417b798d76898997fd38846be646cda2ef8d758515a710",
    "6869a92e8c25c6606c6bea857109e0fb8bea2a3392d12ec93bb0b4afd4cf686e",
})


def tracked_files(root):
    """Every file git tracks under `root`, as paths relative to it (AssertionError if git cannot list them)."""
    import subprocess
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=False)
    if out.returncode != 0:
        raise AssertionError("git ls-files failed: %s" % out.stderr.decode("utf-8", "replace"))
    return [Path(n) for n in out.stdout.decode("utf-8").split("\0") if n]


def unpublished_opinions(root, paths):
    """The `paths` (relative to `root`) that are an unpublished opinion by file name or by content hash, sorted."""
    import fnmatch
    import hashlib
    found = set()
    for rel in paths:
        if any(fnmatch.fnmatch(rel.name, pattern) for pattern in UNPUBLISHED_OPINION_PATTERNS):
            found.add(rel)
            continue
        full = root / rel
        if full.is_file() and not full.is_symlink():
            if hashlib.sha256(full.read_bytes()).hexdigest() in UNPUBLISHED_OPINION_SHA256:
                found.add(rel)
    return sorted(found)


def wrong_app_item(section):
    """Item 7 «App marcada por error» of §4 of fuentes-de-datos.md, flattened, up to the next numbered item."""
    m = re.search(r"\n7\. \*\*App marcada por error\*\*(.*?)(?=\n\d+\. \*\*|\Z)", section, re.S)
    if m is None:
        raise AssertionError("no «App marcada por error» item in §4")
    return flat(re.sub(r"^\s*> ?", "", m.group(1), flags=re.M))


def human_promises(item):
    """What item 7 must not say: a promise of a human confirmation to whoever reports an app."""
    low = item.lower()
    return [bad for bad in ("si se confirma", "hashes-allow.txt") if bad in low]


class LegalRegister(unittest.TestCase):
    def test_unpublished_opinions_are_not_in_the_repository(self):
        paths = tracked_files(ROOT)
        self.assertGreater(len(paths), 100)
        self.assertEqual([], unpublished_opinions(ROOT, paths))

    def test_unpublished_opinions_self_test(self):
        import hashlib
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "legal").mkdir()
            names = [Path("legal/2026-12-20-r2-sin-comprobar.md"), Path("legal/other.md")]
            for n in names:
                (root / n).write_text("x")
            self.assertEqual([], unpublished_opinions(root, names))
            bad = [Path("legal/2026-12-20-c02-tres-fuentes.md"), Path("a/x-c02-ronda2-redactado.md"),
                   Path("dictamen-residuo-tranco.md"), Path("legal/2026-12-20-c02-ronda3.md"),
                   Path("legal/2026-12-11-ampliacion-de-fuentes.md")]
            self.assertEqual(sorted(bad), unpublished_opinions(root, names + bad))  # by name, even if not on disk
            # By content: a renamed copy whose bytes hash to a private original is found.
            probe = b"probe"
            saved = UNPUBLISHED_OPINION_SHA256
            try:
                globals()["UNPUBLISHED_OPINION_SHA256"] = frozenset({hashlib.sha256(probe).hexdigest()})
                (root / "renamed.md").write_bytes(probe)
                self.assertEqual([Path("renamed.md")], unpublished_opinions(root, names + [Path("renamed.md")]))
            finally:
                globals()["UNPUBLISHED_OPINION_SHA256"] = saved
        self.assertEqual(10, len(UNPUBLISHED_OPINION_SHA256))

    def test_hash_section_promises_no_human_confirmation(self):
        item = wrong_app_item(legal_section("## 4. "))
        self.assertIn("ESET `malware-ioc`, Cisco Talos IOCs o Echap `stalkerware-indicators`", item)
        self.assertIn("seguridad.egt17baa@gmail.com", item)
        self.assertEqual([], human_promises(item))

    def test_what_egtkorin_says_by_itself_has_its_channel(self):
        # Counsel's literals: a risk level or an access comes from no source, so no source can correct it.
        item = wrong_app_item(legal_section("## 4. "))
        self.assertIn(
            "Si lo que crees erróneo es el nivel de riesgo, un acceso o que la app aparezca como app de control parental "
            "o de supervisión, eso no viene de una lista: lo calcula o lo lee EgtKorin. Escribe a "
            "seguridad.egt17baa@gmail.com con el nombre de paquete, la versión y lo que crees que está mal. Si es un "
            "error, se corregirá en una versión posterior.", item)
        self.assertIn(
            "If what you believe is wrong is the risk level, an access, or the app being shown as a parental control or "
            "monitoring app, that does not come from a list: EgtKorin calculates it or reads it. Write to "
            "seguridad.egt17baa@gmail.com with the package name, the version and what you believe is wrong. If it is an "
            "error, it will be corrected in a later version.", item)

    def test_who_flagged_an_app_and_when_it_stops_matching(self):
        # Counsel's literals. A fixed copy does not change by itself, so the next publication is not the term for it.
        item = wrong_app_item(legal_section("## 4. "))
        for literal in (
                "muestra como coincidencia con una fuente de malware conocido o con una lista pública de apps espía y crees "
                "que es un error, pide la corrección a la fuente que nombra la coincidencia",
                "Cuando la fuente lo retira, deja de coincidir: con ESET y Cisco Talos, desde la publicación siguiente; con "
                "Echap, cuando el proyecto revisa los cambios de esa fuente, una vez al mes y en cada versión de la app. Si es "
                "urgente o la fuente no responde, escribe a seguridad.egt17baa@gmail.com y el proyecto lo mirará sin esperar "
                "a esa revisión.",
                "Un móvil recibe el cambio cuando EgtKorin descarga las listas nuevas. Cada versión de la app lleva unas listas "
                "preparadas antes de publicarla: recién instalada, puede mostrar una coincidencia ya retirada hasta que "
                "descargue las nuevas.",
                "A phone gets the change when EgtKorin downloads the new lists. Each version of the app carries lists prepared "
                "before it was published: just after it is installed, it may show a match that has already been withdrawn until "
                "it downloads the new ones.",
                "shows as a match with a source of known malware or with a public list of spy apps, and you think it is a "
                "mistake, ask the source named in the match for the correction (ESET `malware-ioc`, Cisco Talos IOCs or Echap "
                "`stalkerware-indicators`).",
                "Once the source removes it, it stops matching: with ESET and Cisco Talos, from the next publication; with "
                "Echap, when the project reviews the changes of that source, once a month and with each version of the app. If "
                "it is urgent or the source does not answer, write to seguridad.egt17baa@gmail.com and the project will look "
                "at it without waiting for that review."):
            self.assertEqual(item.count(literal), 1, literal[:40])
        self.assertNotIn("cuando la fuente lo retira, deja de coincidir desde la publicación siguiente", item)

    def test_hash_section_self_test(self):
        text = "\n7. **App marcada por error** x\n   > Si se confirma, su hash se añade a `data/hashes-allow.txt`.\n"
        self.assertEqual(["si se confirma", "hashes-allow.txt"], human_promises(wrong_app_item(text)))
        two_items = "\n7. **App marcada por error** pide la corrección.\n8. **Otro** si se confirma\n"
        self.assertEqual([], human_promises(wrong_app_item(two_items)))


# Plan 5c Task FP-5d: the runbook of the false-positive channel (docs/legal/falsos-positivos.md).
RUNBOOK = ROOT / "docs" / "legal" / "falsos-positivos.md"
# The public form of counsel's reading of the texts of the procedure for relisted names (§8 of this opinion).
CHECKER_OPINION = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-textos-del-comprobador.md"


# Counsel's definition of a formal claim, copied word for word: FP-5d copies it literally
# into the runbook, and without it the mailbox would be a removal button (amendment 70).
COUNSEL_FORMAL_CLAIM = (
    '**Reclamación formal.** Cuenta como reclamación formal, y solo ella, el mensaje que cumple **todos** '
    'estos requisitos: 1. **Por dónde.** Llega por escrito al buzón seguridad.egt17baa@gmail.com. Un '
    'aviso o un comentario en GitHub, un mensaje en redes sociales o cualquier otro cauce no es una '
    'reclamación formal. 2. **Quién reclama.** (a) El titular del nombre de dominio listado o del dominio '
    'del que cuelga; (b) quien actúe en su nombre (abogado, apoderado o representante legal), diciendo en '
    'nombre de quién actúa; o (c) una autoridad pública o un órgano judicial, en el ejercicio de sus '
    'funciones. 3. **Identificación.** Dice quién reclama: nombre y apellidos o razón social, y una '
    'dirección de contacto. Un mensaje anónimo o firmado solo con un seudónimo no es una reclamación '
    'formal. 4. **Qué dominio.** Escribe el nombre o los nombres de dominio exactos. Una reclamación '
    'genérica («todas mis webs», «mi empresa») no basta para los nombres que no escribe. 5. **Con qué '
    'base.** Dice, aunque sea en una frase, por qué pide que el dominio deje de figurar (por ejemplo, que '
    'la web es suya y legítima y la inclusión perjudica su reputación o su actividad), y pide '
    'expresamente que se retire. 6. **Prueba de que el dominio es suyo** (no se exige a una autoridad), '
    'una de estas: - el mensaje se envía desde una dirección de correo de ese dominio o del dominio del '
    'que cuelga, y el correo llega autenticado para ese dominio (SPF o DKIM); - el dominio publica en su '
    'DNS un registro TXT con el texto `egtkorin-reclamacion=<AAAA-MM-DD>`, con la fecha del mensaje; - lo '
    'firma un abogado o representante que se identifica y declara actuar en nombre del titular. 7. '
    '**Idioma.** Está escrito en español o en inglés. **Qué pasa con una reclamación formal.** Si el '
    'dominio figura en una lista de peligro (`phishing` o `malware`) de la publicación vigente, sale de '
    'ella en la **publicación siguiente** de las listas, por una línea de la regla 7 (véase «Líneas de la '
    'regla 7»). El caso se estudia **después**, con el abogado. La retirada no es una valoración del '
    'dominio ni el reconocimiento de lo que afirma la reclamación. Si el dominio no figura en ninguna '
    'lista de peligro, se responde con el texto fijo B3; si figura solo en una lista que no es de peligro '
    '(anuncios, rastreadores, acortadores o alojamientos), con el B4 y se estudia sin retirada previa; si '
    'se refiere a una app o a un archivo (lista de *hashes*), con el B6. **Un nombre y el mismo con '
    '`www.`.** En las listas de peligro (`phishing` y `malware`), EgtKorin trata un nombre de dominio y ese '
    'mismo nombre con un solo `www.` delante como un único sitio. Por eso, la retirada de uno vale para los '
    'dos, aunque la reclamación escriba solo uno. Este trato no se extiende a ningún otro subdominio. '
    '**Lo que no llega a eso** recibe '
    'la respuesta automática del buzón (§2.A) y, si alguien de una sesión del proyecto lo lee, el texto '
    'fijo B1. No se retira nada. **Una solicitud de protección de datos** (arts. 15 a 22 RGPD) no es una '
    'reclamación formal y no necesita los requisitos 4 a 6: basta con que diga qué derecho ejerce y sobre '
    'qué dato. Una oposición (art. 21) al tratamiento de un dominio que identifica a quien la ejerce se '
    'resuelve retirándolo (regla 7; §4.8 de `fuentes-de-datos.md`). Si hay dudas razonables sobre la '
    'identidad, se pide solo lo imprescindible para resolverlas (art. 12.6 RGPD).'
)

# Counsel's paragraph on the channel's personal data (M-13), word for word.
COUNSEL_DATA_PROTECTION = (
    '**Datos personales del canal.** Responsable: Egt17baa, seudónimo del titular del proyecto; contacto: '
    'seguridad.egt17baa@gmail.com. Finalidad: responder a los avisos de falsos positivos y a las '
    'reclamaciones, y limitar el abuso del canal. Base jurídica: interés legítimo (art. 6.1.f RGPD). '
    'Datos: el nombre de la cuenta de GitHub que abre el aviso y el dominio avisado; en el buzón, lo que '
    'contenga el mensaje. Destinatarios de los mensajes del buzón: Google (Gmail) y un servicio de '
    'asistente de inteligencia artificial que el responsable usa para preparar la respuesta y que puede '
    'leerlos; ambos pueden tratar los datos fuera del Espacio Económico Europeo, con una decisión de '
    'adecuación o cláusulas contractuales tipo de la Comisión Europea. '
    'Conservación: el aviso queda público en GitHub, que es responsable '
    'independiente de su plataforma; los correos del buzón se conservan mientras dure el caso y el plazo '
    'de prescripción de las acciones que pudieran derivarse. Derechos (acceso, rectificación, supresión, '
    'oposición, limitación): por seguridad.egt17baa@gmail.com; también puedes reclamar ante la Agencia '
    'Española de Protección de Datos (aepd.es).'
)

# Counsel's «Registro», word for word.
COUNSEL_REGISTER = (
    '**Registro.** El motivo de cada línea de la regla 7 y el enlace al caso no se guardan en el '
    'repositorio: viven solo en el buzón seguridad.egt17baa@gmail.com, con la referencia de la línea como '
    'etiqueta. En el repositorio solo quedan la línea de `data/falsos-positivos.txt` y, en '
    '`docs/legal/revision-mensual.md`, la constancia de cada revisión.'
)


def unquoted(text):
    """The text with the «> » of every quote line taken away, flattened: a quoted text reads as its words."""
    return flat(re.sub(r"^> ?", "", text, flags=re.M))


def quote_after(text, marker):
    """The quote that follows the line holding `marker` (blank quote lines included), flattened."""
    lines = text[text.index(marker):].splitlines()[1:]
    quote, started = [], False
    for line in lines:
        if line.startswith(">"):
            quote.append(line[2:] if line.startswith("> ") else "")
            started = True
        elif started:
            break
    if not quote:
        raise AssertionError("no quote after " + marker)
    return flat("\n".join(quote)).strip()


def fixed_form(text, start):
    """The fixed line form quoted as `- <AAAA-MM-DD> ...` that starts with `start`, without its backticks."""
    m = re.search(r"^> `(%s[^`]*)`$" % re.escape(start), text, re.M)
    if m is None:
        raise AssertionError("no fixed form " + start)
    return m.group(1)


class FalsePositiveRunbook(unittest.TestCase):
    def setUp(self):
        self.text = RUNBOOK.read_text(encoding="utf-8")
        self.flat = unquoted(self.text)

    def test_fp_runbook_names_no_removal_power_and_legal_demand_path(self):
        import fp_triage
        # Amendment 66: the formal route is FORMAL_ROUTE, written as the constant has it; a report removes nothing;
        # a formal claim removes first (D5); the monthly relation works from the label `sigue-listado` (C5).
        self.assertIn("`FORMAL_ROUTE`", self.text)
        self.assertIn(fp_triage.FORMAL_ROUTE, self.text)
        self.assertIn("**Ningún aviso, ni ningún número de avisos, retira una entrada**", self.flat)
        self.assertIn("sale de ella en la **publicación siguiente** de las listas, por una línea de la regla 7",
                      self.flat)
        # Prior removal only in the danger lists (owner, 2026-12-20: «Solo listas de peligro»).
        self.assertIn("Ante una reclamación formal sobre un dominio de una lista de peligro (`phishing` o `malware`), "
                      "lo primero es **retirarlo**, no discutir; el caso se estudia después. En las demás listas se "
                      "estudia sin retirada previa.", self.flat)
        self.assertNotIn("lo primero es **retirar** el dominio", self.flat)
        self.assertIn("Ante el buzón, **lo único que hace el titular** es abrir una sesión del proyecto cuando llega "
                      "algo.", self.flat)
        self.assertIn("`%s`" % fp_triage.LABEL_STILL, self.text)
        self.assertIn("no usa ninguna IA", self.flat)
        self.assertIn("Interaction limits", self.text)
        for flood in ("`existing_users`", "409", "no puede abrir avisos, comentar, reaccionar ni editar"):
            self.assertIn(flood, self.flat)
        self.assertIn("una reclamación formal puede sacar un dominio de las listas mientras se estudia, también si al "
                      "final no tiene razón", self.flat)

    def test_fp_runbook_has_counsels_formal_claim_definition(self):
        self.assertIn(COUNSEL_FORMAL_CLAIM, self.flat)
        # The definition points at these sections and texts: each one exists in the runbook.
        self.assertIn("### 2.A Respuesta automática del buzón", self.text)
        self.assertIn("## 3. Líneas de la regla 7", self.text)
        for b in ("B1", "B3", "B4", "B6"):
            self.assertIn("**%s. " % b, self.text)
        self.assertIn(COUNSEL_REGISTER, self.flat)

    def test_fp_runbook_says_that_a_name_and_its_www_leave_together(self):
        # Counsel's sentences for the session, word for word (the paragraph is in COUNSEL_FORMAL_CLAIM).
        for section, end, sentence in (
                ("### 2.C", "### 2.D", "Antes de enviar B3 se comprueba también el mismo nombre con o sin `www.`."),
                ("## 3.", "## 4.",
                 "En las listas de peligro quita también la pareja del nombre con o sin `www.` (§2.B)")):
            self.assertIn(sentence, flat(self.text.split("\n" + section)[1].split("\n" + end)[0]))

    def test_fp_runbook_review_is_monthly(self):
        import fp_triage
        self.assertNotIn("semestral", self.text.lower())
        self.assertIn("La revisión de los avisos que siguen listados es **mensual**", self.text)
        # The two line forms of docs/legal/revision-mensual.md, filled in, are what the watchdogs of FP-5b read.
        review = fixed_form(self.text, "- <AAAA-MM-DD> · relación del")
        look = fixed_form(self.text, "- <AAAA-MM-DD> · nombres vueltos a listar")
        filled = lambda form: form.replace("<AAAA-MM-DD>", "2027-01-02").replace("<n>", "3")
        self.assertEqual(datetime.date(2027, 1, 2), fp_triage.last_review(filled(review)))
        self.assertEqual(datetime.date(2027, 1, 2), fp_triage.last_relisted_look(filled(look)))

    def test_fp_runbook_has_data_protection_paragraph(self):
        self.assertIn(COUNSEL_DATA_PROTECTION, self.flat)
        self.assertIn("## 8. Datos personales", self.text)

    def test_fp_runbook_rule7_texts_are_counsels(self):
        opinion = CHECKER_OPINION.read_text(encoding="utf-8")
        for marker, mine in (("«Líneas de la regla 7»:**", "## 3. Líneas de la regla 7"),
                             ("`docs/legal/falsos-positivos.md`, procedimiento:**", "## 4. Nombres vueltos a listar"),
                             ("**Cabecera de `docs/legal/revision-mensual.md`:**", "empieza con esta cabecera:")):
            self.assertEqual(quote_after(opinion, marker), quote_after(self.text, mine), marker)
        self.assertEqual(fixed_form(opinion, "- <AAAA-MM-DD> · nombres vueltos a listar"),
                         fixed_form(self.text, "- <AAAA-MM-DD> · nombres vueltos a listar"))

    def test_fp_runbook_promises_no_term_and_gives_no_cause(self):
        # The 7 days are the scheduling of a session and of the watchdog, said once, inside counsel's procedure;
        # no other sentence carries a term. No line of rule 7 is quoted, so no cause is paired.
        self.assertEqual(1, self.flat.count("7 días"))
        self.assertIn("que cero y pasan 7 días sin constancia, el proceso automático lo dice", self.flat)
        for bad in ("siete días", "en un plazo de", "nos comprometemos", "<via-formal>"):
            self.assertNotIn(bad, self.flat.lower())
        self.assertIsNone(re.search(r"retirada:\d{4}-\d{2}-\d{2}-\d+", self.text))

    def test_fp_runbook_self_test(self):
        sample = "x\n**M:**\n\n> a\n>\n> b `c`\n\nfin\n> `- <AAAA-MM-DD> · z: <n>`\n"
        self.assertEqual("a b `c`", quote_after(sample, "**M:**"))
        self.assertEqual("- <AAAA-MM-DD> · z: <n>", fixed_form(sample, "- <AAAA-MM-DD> · z"))
        with self.assertRaises(AssertionError):
            quote_after("**M:**\n\nfin\n", "**M:**")
        with self.assertRaises(AssertionError):
            fixed_form(sample, "- <AAAA-MM-DD> · y")
        self.assertNotIn(COUNSEL_FORMAL_CLAIM, unquoted(self.text.replace("**Con qué base.**", "**Base.**")))

    def test_fuentes_4_2_says_one_reference_form(self):
        # Counsel's text (j) (amendment 73), in FP-5d's commit.
        self.assertIn("referencia, sin datos personales; la referencia es la misma para toda retirada y no dice su "
                      "motivo;", flat(legal_section("## 4. ")))


GATE = ROOT / "docs" / "release-gate.toml"
README = ROOT / "README.md"


def gate_item(item_id):
    """The item of docs/release-gate.toml with this id, which must be required by release_gate.py."""
    import tomllib
    import release_gate
    items = [it for it in tomllib.loads(GATE.read_text(encoding="utf-8"))["item"] if it["id"] == item_id]
    if len(items) != 1:
        raise AssertionError("%s: %d items" % (item_id, len(items)))
    if item_id not in release_gate.REQUIRED_IDS:
        raise AssertionError("%s is not in REQUIRED_IDS" % item_id)
    return items[0]


class ReleaseGateV1(unittest.TestCase):
    """Plan 5c Task FP-6 Step 5: the V1 gate of the
    false-positive control, seven items, the fork-workflow setting and one open question. An item may be closed
    when met, like every other gate item, but then it carries its evidence (release_gate.py)."""

    def item(self, item_id, *needles):
        it = gate_item(item_id)
        for field in ("id", "what", "source", "closed", "evidence"):
            self.assertIn(field, it, item_id)
        self.assertIsInstance(it["closed"], bool, item_id)
        self.assertIsInstance(it["evidence"], str, item_id)
        if it["closed"]:
            self.assertTrue(it["evidence"].strip(), "%s is closed without evidence" % item_id)
        for n in needles:
            self.assertIn(n, it["what"], item_id)
        return it

    def test_release_gate_has_false_positive_control_item(self):
        self.item("FP6-CONTROL", "lists-dry-run.yml", "SIN --popularity-pending", "0 en la puerta de salida")

    def test_release_gate_has_lists_yml_enable_item(self):
        self.item("FP6-LISTS-YML", "lists.yml sigue desactivado", "contiene el control", "tras el merge del PR de la V1",
                  "0 en la puerta de salida y en los canarios")

    def test_release_gate_has_lists_never_block_item(self):
        self.item("FP6-LISTS-NEVER-BLOCK", "lists.yml se activa solo sobre una cabeza de main",
                  "data/never-block.txt", "servicio de contraseñas filtradas (api.pwnedpasswords.com)",
                  "ese cambio llega primero a main")

    def test_release_gate_has_plan_5c_release_items(self):
        self.item("P5C-SNAPSHOT-KINDS", "shorteners, hosting, psl y stalkerware")
        self.item("P5C-SOURCE-OFFER", "list-licences.json", "listas copyleft de su instantánea")
        self.item("P5C-LISTS-AGE", "como mucho 6 días antes de compilar la release")

    def test_release_gate_has_camera_dependency_osv_item(self):
        self.item("P5C-QR-LIBS-OSV", "OSV", "com.journeyapps:zxing-android-embedded 4.3.0", "com.google.zxing:core 3.5.4")

    def test_release_gate_has_privacy_checker_item(self):
        self.item("P6-PRIVACY-CHECKER", "docs/legal/privacidad.md", "en español y en inglés",
                  "la fila del permiso de cámara", "el párrafo del comprobador")

    def test_release_gate_has_fork_workflow_approval_item(self):
        it = self.item("FP6-FORK-APPROVAL", "Antes de activar lists.yml", "aprobación para los flujos de forks",
                       "Valor exigido: aprobación obligatoria para todos los colaboradores externos, el más estricto",
                       "Cualquier otro valor, o no poder leerlo, impide activar lists.yml",
                       "La evidencia es la lectura del titular en Ajustes, con la frase y la fecha")
        # The public text says the setting and its value, never why (review of FP-6, I-2).
        self.assertNotIn("caché", it["what"])

    def test_release_gate_has_first_report_exercise_item(self):
        self.item("FP6-FIRST-REPORT", "aviso de prueba", "lo contesta y lo cierra solo", "T7", "cerrado y bloqueado")

    def test_release_gate_has_formal_route_test_message_item(self):
        self.item("FP6-FORMAL-ROUTE", "mensaje de prueba a FORMAL_ROUTE", "el titular dice que lo vio",
                  "la respuesta automática recibida es igual, letra por letra, al texto 2.A")

    def test_release_gate_has_monthly_review_start_item(self):
        self.item("FP6-MONTHLY-REVIEW", "revisión mensual sin el titular", "sesión del proyecto programada",
                  "vigilante de FP-5b", "procedimiento privado del proyecto", "registro")
        self.assertNotIn("reclamación formal", gate_item("FP6-MONTHLY-REVIEW")["what"])

    def test_release_gate_has_ci_output_tests_item(self):
        self.item("FP6-CI-OUTPUT-TESTS", "no_upload_artifact_path_holds_fp_report_or_dumps",
                  "ci_output_of_fp_control_names_no_domain", "cabeza de la V1")

    def test_release_gate_has_withdrawal_note_needs_fp7_item(self):
        self.item("FP6-WITHDRAWAL-NOTE", "«y la app lo indica»",
                  "MALWARE_WITHDRAWAL_NOTE", "category_without_a_list_is_not_shown_as_protecting")

    def test_release_gate_quotes_the_phrase_of_the_note_in_force(self):
        # The phrase the gate item quotes is in both notes, so the rule can never be met by looking
        # for a phrase nobody publishes.
        sys.path.insert(0, str(ROOT / "scripts"))
        import publish_lists as pl
        quoted = re.findall("«([^»]+)»", gate_item("FP6-WITHDRAWAL-NOTE")["what"])
        self.assertEqual(["y la app lo indica"], quoted)
        for note in (pl.MALWARE_WITHDRAWAL_NOTE, pl.MALWARE_WITHDRAWAL_NOTE_NO_PHISHING):
            self.assertIn(quoted[0], note)
            self.assertIn("and the app says so", note)

    def test_release_gate_has_shrink_floor_item(self):
        it = self.item("FP6-SHRINK-FLOOR", "merma y de suelo", "tras la primera publicación real", "lists.yml con dry_run",
                       "con --previous", "La evidencia es su registro, con una línea por fuente")
        self.assertNotIn("Pregunta abierta", it["what"])

    def test_release_gate_has_manual_checklist_item(self):
        self.item("P6-06", "«Comprobaciones manuales pendientes»", "tiene su resultado, con fecha",
                  "vista en un móvil real con Android 17", "demostrada por la prueba de emulador que nombra", "límite escrito",
                  "no admiten límite si se pueden probar", "«siempre activa» y el bloqueo sin VPN en el móvil")

    def test_gate_item_self_test(self):
        with self.assertRaises(AssertionError):
            gate_item("FP6-NO-SUCH-ITEM")


# The two papers of the app, each in one file, Spanish first: file -> (title in each language, items of the gate that close
# it).
LEGAL_PAPERS = {
    "aviso-legal.md": ("# Aviso legal de EgtKorin", "# EgtKorin legal notice", ("P6-LEGAL-NOTICE",)),
    "privacidad.md": ("# Política de privacidad de EgtKorin", "# EgtKorin privacy policy",
                      ("PLAN3-PRIVACY", "P6-PRIVACY-CHECKER")),
}
VERSION_LINES = (r"\*Versión de (.+?)\. Se aplica a EgtKorin desde la versión (.+?)\.\*",
                 r"\*Version of (.+?)\. It applies to EgtKorin from version (.+?)\.\*")
# Until the release gives them their date and version, both papers say that they are a draft.
DRAFT_LINES = (
    "*Borrador. Todavía no está en vigor ni se aplica a ninguna versión publicada. Llevará su fecha y su versión cuando se "
    "publique.*",
    "*Draft. Not yet in force; it does not apply to any published version. It will carry its date and version when it is "
    "published.*")
README_DRAFT = " (borrador, aún no en vigor)"
MAILBOX = "seguridad.egt17baa@gmail.com"
# What the policy says of each thing it keeps (up to the colon) and for how long, in Spanish and then in English.
POLICY_TERMS = (
    ("Tus ajustes",
     "Hasta que los cambies"),
    ("Registro de bloqueos",
     "7 días. Lo que los pasa se borra en una limpieza diaria, que Android puede retrasar un poco"),
    ("Tus excepciones del filtro y su fecha",
     "Hasta que las quites"),
    ("Resultados del análisis de apps",
     "Mientras la app siga instalada. Si la desinstalas, se borra en un análisis posterior; con el antivirus de "
     "apps desactivado, no se borra hasta que lo actives"),
    ("Señales de vigilancia",
     "Lo mismo que los resultados del análisis de apps"),
    ("Las apps que marcas como de confianza",
     "Hasta que les quites la confianza en su ficha o desinstales la app; entonces se borra en un análisis "
     "posterior, y con el antivirus de apps desactivado no se borra hasta que lo actives. Si la app está "
     "archivada u oculta, o es de fábrica, se conserva"),
    ("Resultados del antimalware de archivos (si lo activas)",
     "Mientras el archivo exista; si ya no está, se borra en un análisis posterior. Con el antimalware de "
     "archivos desactivado o sin el acceso a los archivos, no se borra hasta que lo actives y le des ese acceso"),
    ("Cuarentena",
     "Hasta que lo restaures o lo borres"),
    ("Lo que restauras",
     "Mientras el archivo exista; si ya no está, se borra en un análisis posterior. Con el antimalware de "
     "archivos desactivado o sin el acceso a los archivos, no se borra hasta que lo actives y le des ese acceso"),
    ("Las listas descargadas",
     "Hasta que otras las sustituyan"),
    ("Datos de funcionamiento",
     "Se van sustituyendo por los nuevos; los avisos sobre archivos, hasta que los veas o los cierres; si había "
     "otra VPN, hasta que el filtro funcione o lo apagues; si ha arrancado solo alguna vez y si tocaste "
     "«Entendido», hasta que borres los datos de EgtKorin o lo desinstales"),
    ("Your settings",
     "Until you change them"),
    ("Block log",
     "7 days. What is older is deleted in a daily clean-up, which Android may delay a little"),
    ("Your filter exceptions and their date",
     "Until you remove them"),
    ("App scan results",
     "While the app stays installed. If you uninstall it, they are deleted in a later analysis; with the app "
     "antivirus off, they are not deleted until you turn it on"),
    ("Signs of monitoring",
     "The same as the app scan results"),
    ("The apps you mark as trusted",
     "Until you withdraw your trust on the app's page or uninstall the app; it is then deleted in a later "
     "analysis, and with the app antivirus off it is not deleted until you turn it on. If the app is archived or "
     "hidden, or came with the phone, it is kept"),
    ("File antimalware results (if you turn it on)",
     "While the file exists; once it is gone, deleted in a later analysis. With the file antimalware off, or "
     "without access to the files, it is not deleted until you turn it on and give it that access"),
    ("Quarantine",
     "Until you restore or delete it"),
    ("What you restore",
     "While the file exists; once it is gone, deleted in a later analysis. With the file antimalware off, or "
     "without access to the files, it is not deleted until you turn it on and give it that access"),
    ("The downloaded lists",
     "Until others replace them"),
    ("Operating data",
     "Replaced by the new ones as they come; notices about files, until you see or close them; whether there was "
     "another VPN, until the filter runs or you turn it off; whether it has ever started by itself and whether you "
     "tapped “Got it”, until you clear EgtKorin's data or uninstall it"),
)
# The rows of its table of permissions.
POLICY_PERMISSIONS = (
    "Internet y estado de la red",
    "VPN (se pide al activar el filtro)",
    "Notificaciones",
    "Servicio en primer plano, mantener el móvil despierto y arranque",
    "Ver todas las apps instaladas",
    "Pedir la desinstalación de apps",
    "Cámara (se pide al tocar «Escanear QR»)",
    "Acceso a todos los archivos (solo si activas el antimalware de archivos)",
    "Internet and network state",
    "VPN (asked when you turn on the filter)",
    "Notifications",
    "Foreground service, keeping the phone awake and start at boot",
    "See all installed apps",
    "Request app uninstall",
    "Camera (asked when you tap “Scan QR code”)",
    "All files access (only if you turn on the file antimalware)",
)


def is_draft(text):
    return any(line in text for line in DRAFT_LINES)


def readme_link_problems(name, text, readme):
    """README.md links the paper, and says after each link that it is a draft while it is one, and only then."""
    after = [readme[m.end():m.end() + 60] for m in re.finditer(re.escape("](docs/legal/%s)" % name), readme)]
    marked = [flat(x).startswith(README_DRAFT) for x in after]
    if not after or any(m != is_draft(text) for m in marked):
        return ["%s: not linked from the README as what it is" % name]
    return []


def paper_problems(name, text, closed):
    """What is wrong in the shape of one of the papers. Under each title it has either its date and version or the line that
    says it is a draft, the same in both languages, and the draft only while no item of the gate that closes it is
    `closed`. A gap to fill in is never right."""
    spanish_title, english_title, _ = LEGAL_PAPERS[name]
    halves = text.split("\n---\n")
    if len(halves) != 2 or not halves[0].startswith(spanish_title + "\n") \
            or not halves[1].lstrip("\n").startswith(english_title + "\n"):
        return ["%s: not one part in Spanish and one in English" % name]
    points = [re.findall(r"^\*\*(\d+)\. ", half, re.M) for half in halves]
    out = []
    if points[0] != points[1] or points[0] != [str(n + 1) for n in range(len(points[0]))] or not points[0]:
        out.append("%s: not the same points in both languages" % name)
    if [half.count("\n|") for half in halves[:1]] != [half.count("\n|") for half in halves[1:]]:
        out.append("%s: not the same rows in both languages" % name)
    if set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]*\w", text)) != {MAILBOX}:
        out.append("%s: another mailbox" % name)
    if re.search(r"\[(?:fecha|date|vX\.Y\.Z)\]", text):
        out.append("%s: a gap not filled in" % name)
    if is_draft(text):
        under = [half.lstrip("\n").split("\n")[2:3] == [line] for half, line in zip(halves, DRAFT_LINES)]
        if under != [True, True] or any(re.search(p, text) for p in VERSION_LINES):
            out.append("%s: a draft in one language only, or with a version" % name)
        return out + (["%s: closed in the gate and still a draft" % name] if closed else [])
    lines = [re.findall(pattern, half) for pattern, half in zip(VERSION_LINES, halves)]
    if [len(x) for x in lines] != [1, 1]:
        return out + ["%s: no line with its date and version" % name]
    values = tuple(x[0] for x in lines)
    try:
        if values[0] != values[1]:
            raise ValueError("not the same in both languages")
        datetime.date.fromisoformat(values[0][0])
        release_version.parse_tag(values[0][1])
    except ValueError as e:
        out.append("%s: %s" % (name, e))
    return out


class LegalPapers(unittest.TestCase):
    def read(self, name):
        return (ROOT / "docs" / "legal" / name).read_text(encoding="utf-8")

    def says(self, name, *literals):
        text = flat(self.read(name))
        for literal in literals:
            self.assertIn(literal, text, name)

    def test_both_are_whole_and_linked_from_the_readme(self):
        readme = README.read_text(encoding="utf-8")
        for name, (_, _, items) in LEGAL_PAPERS.items():
            closed = any(gate_item(i)["closed"] for i in items)
            self.assertEqual(paper_problems(name, self.read(name), closed), [])
            self.assertEqual(readme_link_problems(name, self.read(name), readme), [])

    def test_every_link_of_theirs_goes_somewhere(self):
        for name in LEGAL_PAPERS:
            links = re.findall(r"\]\(([^)#]+)(?:#([^)]*))?\)", self.read(name))
            self.assertGreater(len(links), 1, name)
            for path, anchor in links:
                target = ROOT / "docs" / "legal" / path
                self.assertTrue(target.is_file(), path)
                headings = re.findall(r"^#+ (.*)$", target.read_text(encoding="utf-8"), re.M)
                slugs = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
                self.assertIn(anchor or "", slugs | {""}, path)

    def test_neither_says_what_is_not_so(self):
        for name in LEGAL_PAPERS:
            text = flat(self.read(name))
            self.assertNotRegex(text, r"\bPIN\b", name)
            for bad in ("decides mantener", "No se borra al desinstalar la app", "It is not deleted when you uninstall the app"):
                self.assertNotIn(bad, text, name)

    def test_the_notice_says_what_it_must(self):
        self.says(
            "aviso-legal.md",
            "**Los datos de terceros incluidos en las listas se rigen por sus propias licencias, indicadas en `NOTICE`; nada "
            "de este aviso limita los derechos que esas licencias conceden.**",
            "**The third-party data included in the lists is governed by its own licences, listed in `NOTICE`; nothing in this "
            "notice limits the rights those licences grant.**",
            "con una fuente de malware conocido o con una lista pública de apps espía, y crees que es un error, sigue los "
            "pasos de «App marcada por error» en [`docs/legal/fuentes-de-datos.md`](fuentes-de-datos.md#4-",
            "with a source of known malware or with a public list of spy apps, and you think it is a mistake, follow the "
            "steps in «App marcada por error»",
            # Who publishes it, what it does not promise, and what the law does not let it exclude.
            "**1. Quién lo publica.** EgtKorin lo publica Egt17baa, su titular, en "
            "https://github.com/Egt17baa/EgtKorin.",
            "**1. Who publishes it.** EgtKorin is published by Egt17baa, its owner, at "
            "https://github.com/Egt17baa/EgtKorin.",
            "Solo reconoce lo que figura en esas listas o lo que esas reglas señalan. **Ninguna protección lo "
            "detecta todo:** una app, un archivo o una web pueden ser dañinos aunque EgtKorin no diga nada, y lo "
            "que EgtKorin señala puede no serlo. Tampoco reconoce todas las apps que sirven para vigilar a "
            "alguien: que no avise de ninguna no quiere decir que no la haya. «Protección activa» quiere decir "
            "que sus módulos están funcionando, no que el móvil esté a salvo.",
            "It only recognises what is in those lists or what those rules point out. **No protection detects "
            "everything:** an app, a file or a site can be harmful even if EgtKorin says nothing, and what "
            "EgtKorin points out may not be. Nor does it recognise every app that can be used to monitor someone:"
            " the fact that it alerts about none does not mean there is none. “Protection on” means its modules "
            "are working, not that the phone is safe.",
            "**8. Sin garantía.** EgtKorin se ofrece «tal cual», sin garantía de ningún tipo, en los términos de "
            "las secciones 15 a 17 de la GPL. **Esto no se aplica cuando la ley no permita excluir o limitar la "
            "responsabilidad**, por ejemplo por dolo o culpa grave o por daños a las personas, **ni limita los "
            "derechos que la ley te reconoce y que no se pueden excluir.**",
            "**8. No warranty.** EgtKorin is provided “as is”, without warranty of any kind, under sections 15 to"
            " 17 of the GPL. **This does not apply where the law does not allow liability to be excluded or "
            "limited**, for example for wilful misconduct, gross negligence or personal injury, **and it does not"
            " limit the rights the law gives you that cannot be excluded.**")
        # The notice does not name the source of the spy apps, whether it is there or not: NOTICE and its card do.
        self.assertNotRegex(self.read("aviso-legal.md"), r"(?i)echap")

    def test_the_policy_says_what_is_kept_and_what_leaves(self):
        self.says(
            "privacidad.md",
            "| Señales de vigilancia:", "| Signs of monitoring:", "**Informes.**", "**Reports.**",
            "**Comparación con la lista de apps espía.** La lista viene con la app y se actualiza entera, igual para todo el "
            "mundo, y se compara en tu móvil. Nadie recibe qué apps tienes ni si hay coincidencia.",
            "**Comparison with the list of spy apps.** The list comes with the app and is updated whole, the same for "
            "everyone, and it is compared on your phone. Nobody receives which apps you have or whether there is a match.",
            "| Cámara (se pide al tocar «Escanear QR») |", "| Camera (asked when you tap “Scan QR code”) |",
            "El comprobador de enlaces, mensajes y QR trabaja en el móvil: no abre el enlace ni lo consulta en internet, y no "
            "guarda ni envía lo que compruebas.",
            "The checker for links, messages and QR codes works on the phone: it does not open the link or look it up on the "
            "internet, and it does not store or send what you check.",
            "Si esa red no ofrece uno que se pueda usar, EgtKorin usa Quad9 y lo dice en Ajustes.",
            "If that network offers none that can be used, EgtKorin uses Quad9 and says so in Settings.",
            "los números con que Android identifica el archivo", "the numbers Android uses to identify the file",
            "el SHA-256 de lo que lleva dentro", "the SHA-256 of what is inside",
            "| Las apps que marcas como de confianza:", "| The apps you mark as trusted:",
            "Hasta que les quites la confianza en su ficha o desinstales la app;",
            "Until you withdraw your trust on the app's page or uninstall the app;",
            "**7. Si nos escribes.**", "**7. If you write to us.**",
            # What leaves unencrypted, who reads an email, and what stays of a file that is analysed once.
            "reenviar, sin cifrar, las consultas DNS que no bloquea al DNS de salida que elijas.",
            "to forward, unencrypted, the DNS queries it does not block to the outgoing DNS you choose.",
            "reenvía las demás, **sin cifrar**, al DNS",
            "forwards the rest, **unencrypted**, to the",
            "Como las consultas van sin cifrar, también puede verlas quien controle la red que usas",
            "As the queries are unencrypted, whoever controls the network you use",
            "**Quién más lo ve.** Google, que presta el servicio de correo, y un servicio de asistente de "
            "inteligencia artificial que el responsable usa para preparar la respuesta y que puede leerlo. Ambos "
            "pueden tratar los datos fuera del Espacio Económico Europeo, con una decisión de adecuación o "
            "cláusulas contractuales tipo de la Comisión Europea.",
            "**Who else sees it.** Google, which provides the email service, and an artificial intelligence "
            "assistant service that the controller uses to prepare the reply and that may read it. Both may "
            "process the data outside the European Economic Area, under an adequacy decision or the European "
            "Commission's standard contractual clauses.",
            "Un archivo que eliges con «Analizar archivo» o compartes con EgtKorin se analiza una vez, con una "
            "copia temporal que se borra después o, si la app se cierra a medias, la próxima vez que uses esa "
            "función. EgtKorin no guarda el archivo ni su resultado, salvo que acabe en la cuarentena. Si pides "
            "moverlo a ella y no se puede, guarda su nombre y dónde estaba hasta que veas o cierres el aviso.",
            "A file you choose with “Analyse file” or share with EgtKorin is analysed once, using a temporary "
            "copy that is deleted afterwards or, if the app closes halfway, the next time you use that feature. "
            "EgtKorin does not keep the file or its result, unless it ends up in the quarantine. If you ask to "
            "move it there and that is not possible, it keeps its name and where it was until you see or close "
            "the notice.")
        rows = [[c.strip() for c in line.strip("|").split("|")] for line in self.read("privacidad.md").split("\n")
                if line.startswith("| ")]
        kept = tuple((r[0].split(":")[0], r[2]) for r in rows if len(r) == 3 and r[0] not in ("Qué", "What"))
        self.assertEqual(kept, POLICY_TERMS)
        asked = tuple(r[0] for r in rows if len(r) == 2 and r[0] not in ("Permiso", "Permission"))
        self.assertEqual(asked, POLICY_PERMISSIONS)
        # The camera and the checker are told in the README with the same words.
        readme = flat(README.read_text(encoding="utf-8"))
        for sentence in ("EgtKorin solo usa la cámara cuando tocas «Escanear QR» y mientras ves la pantalla de captura.",
                         "Lo que ve la cámara se usa en memoria para leer el código; no se guarda ni se envía.",
                         "no abre el enlace ni lo consulta en internet, y no guarda ni envía lo que compruebas."):
            self.assertIn(sentence, readme)
            self.says("privacidad.md", sentence)

    def test_paper_self_test(self):
        name = "aviso-legal.md"
        good = ("# Aviso legal de EgtKorin\n\n*Versión de {0}. Se aplica a EgtKorin desde la versión {1}.*\n\n**1. Uno.** a "
                + MAILBOX + "\n\n**2. Dos.** b\n\n---\n\n# EgtKorin legal notice\n\n*Version of {2}. It applies to EgtKorin "
                "from version {3}.*\n\n**1. One.** a\n\n**2. Two.** b\n")
        gaps = good.format("[fecha]", "[vX.Y.Z]", "[date]", "[vX.Y.Z]")
        draft = re.sub(r"^\*Version of .*$", DRAFT_LINES[1], re.sub(r"^\*Versión de .*$", DRAFT_LINES[0], gaps, flags=re.M),
                       flags=re.M)
        full = good.format("2027-01-31", "v1.2.3", "2027-01-31", "v1.2.3")
        self.assertEqual(paper_problems(name, draft, False), [])
        for closed in (False, True):
            self.assertEqual(paper_problems(name, full, closed), [])
        self.assertEqual(len(paper_problems(name, draft, True)), 1)
        link, mark = "[aviso](docs/legal/%s)" % name, "(borrador, aún no en vigor)"
        self.assertEqual(readme_link_problems(name, draft, "%s\n%s. x %s %s" % (link, mark, link, mark)), [])
        self.assertEqual(readme_link_problems(name, full, link + " x"), [])
        for text, readme in ((draft, link), (draft, "%s %s y %s" % (link, mark, link)), (full, link + " " + mark), (full, "")):
            self.assertNotEqual(readme_link_problems(name, text, readme), [], readme)
        for text in (gaps, draft + "[fecha]\n", draft.replace(DRAFT_LINES[1], ""), draft.replace(DRAFT_LINES[0], ""),
                     draft.replace(DRAFT_LINES[1], "*Version of 2027-01-31. It applies to EgtKorin from version v1.2.3.*"),
                     full + DRAFT_LINES[0] + "\n",
                     good.format("2027-01-31", "[vX.Y.Z]", "2027-01-31", "[vX.Y.Z]"),
                     good.format("2027-01-31", "v1.2.3", "[date]", "[vX.Y.Z]"),
                     good.format("2027-01-31", "v1.2.3", "2027-02-01", "v1.2.3"),
                     good.format("2027-01-31", "v1.2.3", "2027-01-31", "v1.2.4"),
                     good.format("2027-02-31", "v1.2.3", "2027-02-31", "v1.2.3"),
                     good.format("2027-01-31", "1.2.3", "2027-01-31", "1.2.3"),
                     full.replace("**2. Two.** b", ""), full.replace("**2. ", "**3. "), full.replace("\n---\n", "\n"),
                     full.replace("# EgtKorin legal notice", "# Otro"), full + "| a | b |\n", full + "otro@example.com\n",
                     full.replace(MAILBOX, ""), full.replace("*Version of", "Version of"), full + "[vX.Y.Z]\n"):
            for closed in (False, True):
                self.assertNotEqual(paper_problems(name, text, closed), [], text)


FP_SECTION_NEEDLES = (
    # Method and order of the rules, rule 1b included.
    "Entero en la compilación del canal", "no da nada", "fallo cerrado", "| 1 |", "| 1b |", "| 2 |", "| 3 |",
    "| 4 |", "| 5 |", "| 6 |", "| 7 |",
    # The values written in data/sources.json and how fp_alarm was obtained.
    "262 148", "`max_growth` **0,5**", "`max_removed_top10k` **10**", "`max_removed_share` **0,006**",
    "máx(10; 2 × medido + 5)", "máx(0,005; 2 × medido, redondeado al alza a la milésima)",
    # The dry run, in totals.
    "**130 972**", "**380**", "regla 5: 374", "**0,29 %**", "**0** problemas",
    # The five sources out of V1; malware without any source (amendment 70). Their status, never a reason.
    "`shadowwhisperer-malware`", "`shadowwhisperer-scam`", "`infinitytec-scams`", "`durablenapkin-scam`", "`nocoin`",
    "Por decisión del proyecto sobre su propio producto, no entran en la V1",
    "El tipo `malware` no tiene ninguna fuente en la V1: la V1 no tiene lista de dominios de malware",
    # Said as it is, and the accepted cost of rule 5 on cert-polska.
    "Lo que ningún control quita", "**CrUX no ve 46, y a 39 no los quita ninguna regla**",
    "**La protección principal es medir cada fuente antes de admitirla y la regla 6, no la regla 5.**",
    # Counsel's lote 5c final, point 4: totals next to a source's name are no assessment of it.
    "Que el control quite una entrada no significa que la fuente se haya equivocado ni es una valoración de la fuente o "
    "de sus datos", "Esa decisión no valora esas fuentes, a quienes las mantienen ni ninguna entrada concreta.",
    "en las fuentes `community` medidas en FP-0 dejaría",
    "unas 60 a 100 entradas de 131 162",
    # The C0.2.b basis of each danger source.
    "**Base de C0.2.b de cada fuente de peligro**", "`via: channel`",
)


class FalsePositiveControlDoc(unittest.TestCase):
    """Plan 5c Task FP-6 Step 2: fuentes-de-datos.md §10.9 and the README."""

    def setUp(self):
        self.section = legal_section("### 10.9 ")
        self.flat = flat(self.section)

    def test_section_says_what_fp6_must_say(self):
        missing = [n for n in FP_SECTION_NEEDLES if flat(n) not in self.flat]
        self.assertEqual(missing, [])

    def test_section_never_says_rule_5_prevents_a_repeat(self):
        # No document may say that rule 5 is what keeps the 2026-12-20 defect from returning.
        for bad in ("gracias a la regla 5", "la regla 5 impide", "la regla 5 evita"):
            self.assertNotIn(bad, self.flat.lower())

    def test_section_names_no_domain(self):
        # Totals only: every backticked token with a dot is a file of the repository.
        tokens = [t for t in re.findall(r"`([^`]*)`", self.section) if "." in t]
        self.assertEqual([t for t in tokens if not re.search(r"\.(md|txt|json|toml|tsv|yml|py)$", t)], [])
        # Any label.label outside the backticked file names, whatever its suffix (review of FP-6, m-5); numbers such
        # as «0,29» use a comma, so a dot between two labels with a letter is a name.
        bare = re.sub(r"`[^`]*`", "", self.section)
        self.assertEqual(re.findall(r"\b[a-z0-9-]*[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*\b", bare, re.IGNORECASE), [])

    def test_readme_says_v1_has_no_malware_domain_list(self):
        text = flat(README.read_text(encoding="utf-8"))
        self.assertIn("**La V1 no tiene lista de dominios de malware.**", text)
        self.assertIn("El análisis de archivos y de apps no cambia.", text)
        self.assertNotIn("lista mínima", text)


class AppAlertLimitDoc(unittest.TestCase):
    """The README says, in the words of the app, which apps have no alert and what a declaration does not prove."""

    def test_readme_says_what_the_limits_of_the_app_say(self):
        strings = ROOT / "android/app/src/main/res/values-es/strings.xml"
        for name in ("apps_limits_not_alerted", "apps_limits_declared"):
            sentence = re.search(rf'name="{name}">([^<]+)<', strings.read_text(encoding="utf-8"))
            self.assertIsNotNone(sentence, name)
            self.assertIn(sentence.group(1), flat(README.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
