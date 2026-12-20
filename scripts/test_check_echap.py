#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_echap.py (Plan 5c Task FP-R, amendment 70; decisions-7 §80.2.3, §81.3.2): Echap is a hashes-only
source, checked by the «Echap hashes source» step of lists.yml and lists-dry-run.yml."""
import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_echap as ce  # noqa: E402
import publish_lists as pl  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
LEGAL = ROOT / "docs" / "legal" / "fuentes-de-datos.md"
ECHAP = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
HASHES = {"id": "echap-stalkerware-hashes", "kind": "hashes", "format": "hashes-csv", "column": "SHA256",
          "url": ECHAP + "samples.csv", "name": "Echap stalkerware-indicators (hashes)", "license": "CC-BY-4.0"}
DOMAINS = {"id": "echap-stalkerware-domains", "kind": "malware", "format": "domains",
           "url": ECHAP + "generated/hosts", "name": "Echap stalkerware-indicators (C2 domains)",
           "license": "CC-BY-4.0"}
ESET = {"id": "eset-malware-ioc", "kind": "hashes", "format": "hashes",
        "url": "https://github.com/eset/malware-ioc/archive/refs/heads/master.zip", "name": "ESET malware-ioc",
        "license": "BSD-2-Clause"}
CERT = {"id": "cert-polska", "kind": "phishing", "format": "domains",
        "url": "https://hole.cert.pl/domains/v2/domains.txt", "name": "CERT Polska Warning List (NASK-PIB)",
        "license": "LicenseRef-CERT-Polska-Warning-List"}
STEP = "Echap hashes source"
COMMAND = ('python3 -I scripts/check_echap.py --sources data/sources.json --manifest "$RUNNER_TEMP/out/manifest.json" '
           '--build-out "$RUNNER_TEMP/build.out"')


def manifest(*sources):
    """A manifest with one list per kind of `sources`, each naming its sources as the build does."""
    lists = {}
    for s in sources:
        lists.setdefault(s["kind"], []).append({k: s[k] for k in ("name", "url", "license")})
    return {"format": 1, "generated_at": "2026-12-20T00:00:00Z", "lists": [
        {"id": k, "kind": k, "file": "%s-%s.%s" % (k, "0" * 16, "khs" if k == "hashes" else "kfl"),
         "sha256": "0" * 64, "size": 12, "sources": v} for k, v in lists.items()]}


def report(*lines):
    return "".join(line + "\n" for line in lines)


GOOD_OUT = report("list hashes entries=3301", "source eset-malware-ioc entries=73 skipped=0",
                  "source echap-stalkerware-hashes entries=3228 skipped=0")
GOOD_NOTES = pl.release_body("o/r", frozenset({"CC-BY-4.0"}))


def errors(sources=(HASHES, ESET, CERT), m=None, out=GOOD_OUT, notes=GOOD_NOTES):
    return ce.check_echap(list(sources), manifest(HASHES, ESET, CERT) if m is None else m, out, notes)


def step_lines(workflow, name):
    lines = (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines()
    start = lines.index("      - name: %s" % name)
    end = next(i for i in range(start + 1, len(lines)) if re.match(r"^      (- |#)", lines[i]))
    return lines[start:end]


class CheckEchap(unittest.TestCase):
    def test_echap_hashes_alone_passes(self):
        self.assertEqual(errors(), [])

    def test_echap_in_a_danger_kind_fails(self):
        # Amendment 70 (D1/M-6): an Echap source in any kind but hashes fails closed, with or without the hashes one.
        for kind in ("malware", "phishing", "ads", "trackers"):
            bad = dict(DOMAINS, kind=kind)
            for sources in ((HASHES, bad, ESET), (bad, ESET)):
                got = errors(sources, m=manifest(*sources))
                self.assertTrue(any(kind in e and "Echap" in e for e in got), (kind, got))

    def test_echap_hashes_missing_fails(self):
        got = errors((ESET, CERT), m=manifest(ESET, CERT))
        self.assertEqual(len(got), 1, got)
        self.assertIn("exactly one Echap source", got[0])
        # Two hashes sources of Echap fail too (exactly one).
        other = dict(HASHES, id="echap-two", url=ECHAP + "other.csv")
        self.assertTrue(errors((HASHES, other, ESET), m=manifest(HASHES, other, ESET)))

    def test_echap_found_by_url_prefix_not_by_name(self):
        renamed = dict(HASHES, id="stalkerware-hashes", name="stalkerware-indicators (hashes)")
        out = GOOD_OUT.replace("echap-stalkerware-hashes", "stalkerware-hashes")
        self.assertEqual(errors((renamed, ESET), m=manifest(renamed, ESET), out=out), [])
        lookalike = dict(HASHES, url="https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators-x/master/x")
        self.assertTrue(errors((lookalike, ESET), m=manifest(lookalike, ESET)))

    def test_echap_source_missing_from_manifest_or_not_cc_by_fails(self):
        for m in (manifest(ESET, CERT),                                    # not in the manifest at all
                  manifest(dict(HASHES, license="CC-BY-SA-4.0"), ESET),     # another licence
                  manifest(dict(HASHES, kind="malware"), ESET),             # in another list, not in hashes
                  manifest(HASHES, dict(HASHES, name="again"), ESET)):     # twice in the hashes list
            got = errors(m=m)
            self.assertTrue(any("manifest" in e and "CC-BY-4.0" in e for e in got), (m, got))

    def test_echap_zero_entries_fails(self):
        for out in (GOOD_OUT.replace("entries=3228", "entries=0"),
                    report("source eset-malware-ioc entries=73 skipped=0"),
                    GOOD_OUT + "source echap-stalkerware-hashes entries=3228 skipped=0\n",
                    "source echap-stalkerware-hashes entries=x skipped=0\n"):
            got = errors(out=out)
            self.assertEqual(got, ["korin lists build: no entries from echap-stalkerware-hashes"], out)

    def test_held_echap_passes_only_when_the_manifest_names_no_echap(self):
        # Plan 5c Task FP-3: a held Echap source (its app names unreadable) is left out; the rest is published.
        out = report("list hashes entries=73", "source eset-malware-ioc entries=73 skipped=0",
                     "held echap-stalkerware-hashes")
        self.assertEqual(errors(m=manifest(ESET, CERT), out=out, notes=pl.release_body("o/r")), [])
        got = errors(out=out)
        self.assertEqual(got, ["manifest: the Echap source echap-stalkerware-hashes was held by the build but the "
                               "manifest names it"])
        # A hold of another source changes nothing for Echap.
        other = report("source eset-malware-ioc entries=73 skipped=0", "held eset-malware-ioc")
        self.assertTrue(errors(m=manifest(ESET, CERT), out=other))
        # Counsel's T-HOLD-RAW: the build says `held <id>`, never why; an old line with a reason is no hold.
        old = report("list hashes entries=73", "source eset-malware-ioc entries=73 skipped=0",
                     "held echap-stalkerware-hashes exclude_unreadable")
        self.assertTrue(errors(m=manifest(ESET, CERT), out=old, notes=pl.release_body("o/r")))

    def test_echap_skipped_rows_only_warn(self):
        out = GOOD_OUT.replace("entries=3228 skipped=0", "entries=3228 skipped=7")
        self.assertEqual(errors(out=out), [])
        self.assertEqual(ce.echap_warnings([HASHES, ESET], out),
                         ["echap-stalkerware-hashes: 7 CSV rows skipped (shape drift upstream?)"])
        self.assertEqual(ce.echap_warnings([HASHES, ESET], GOOD_OUT), [])

    def test_notes_without_cc_by_sentence_fail(self):
        for notes in (pl.release_body("o/r"), "", GOOD_NOTES.replace("NOTICE.", "NOTICE")):
            got = errors(notes=notes)
            self.assertEqual(len(got), 1, got)
            self.assertIn("CC_BY_SENTENCE", got[0])

    def test_echap_source_without_id_is_an_error(self):
        # Review m4: an Echap entry without a string `id` is an error line, never a traceback.
        for bad in ({k: v for k, v in HASHES.items() if k != "id"}, dict(HASHES, id=None), dict(HASHES, id=3)):
            got = errors((bad, ESET), m=manifest(bad, ESET))
            self.assertTrue(any("without an id" in e for e in got), (bad, got))
            self.assertEqual(ce.echap_warnings([bad], GOOD_OUT.replace("skipped=0", "skipped=4")), [])

    def test_messages_name_no_list_entry(self):
        # R-143: the step reads no downloaded file and no built list; its messages carry ids, kinds and counts only.
        got = errors((DOMAINS,), m=manifest(ESET), out="", notes="")
        self.assertTrue(got)
        for e in got:
            self.assertNotRegex(e, r"\b[a-z0-9-]+\.(com|org|net|eu)\b")


class Main(unittest.TestCase):
    def run_main(self, sources, m, out):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "sources.json").write_text(json.dumps({"version": 1, "sources": sources}), encoding="utf-8")
            (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
            (d / "build.out").write_text(out, encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stdout):
                code = ce.main(["--sources", str(d / "sources.json"), "--manifest", str(d / "manifest.json"),
                                "--build-out", str(d / "build.out")])
        return code, stdout.getvalue()

    def test_main_passes_and_prints_counts_only(self):
        out = GOOD_OUT.replace("entries=3228 skipped=0", "entries=3228 skipped=2")
        code, printed = self.run_main([HASHES, ESET, CERT], manifest(HASHES, ESET, CERT), out)
        self.assertEqual(code, 0, printed)
        self.assertEqual(printed.splitlines(), [
            "source echap-stalkerware-hashes entries=3228 skipped=2",
            "::warning::echap-stalkerware-hashes: 2 CSV rows skipped (shape drift upstream?)"])

    def test_main_fails_closed(self):
        code, printed = self.run_main([HASHES, DOMAINS, ESET, CERT], manifest(HASHES, DOMAINS, ESET, CERT), GOOD_OUT)
        self.assertEqual(code, 1)
        self.assertTrue(printed.splitlines())
        for line in printed.splitlines():
            self.assertRegex(line, r"^(source \S+ entries=\d+ skipped=\d+|::warning::.*|::error::.*)$")
        self.assertIn("::error::", printed)

    def test_main_computes_the_notes_publish_lists_would_write(self):
        # The notes are publish_lists.release_notes for this manifest: without malware they carry the withdrawal
        # note, and a phishing list from another source makes them (and so this step) fail.
        code, _ = self.run_main([HASHES, ESET, CERT], manifest(HASHES, ESET, CERT), GOOD_OUT)
        self.assertEqual(code, 0)
        other = dict(CERT, id="et-open-phishing", url="https://rules.emergingthreats.net/x.rules",
                     license="BSD-3-Clause")
        code, printed = self.run_main([HASHES, ESET, CERT, other], manifest(HASHES, ESET, CERT, other), GOOD_OUT)
        self.assertEqual(code, 1)
        self.assertIn("withdrawal note", printed)

    def test_main_fails_on_echap_source_without_id(self):
        bad = {k: v for k, v in HASHES.items() if k != "id"}
        code, printed = self.run_main([bad, ESET, CERT], manifest(bad, ESET, CERT), GOOD_OUT)
        self.assertEqual(code, 1)
        self.assertIn("::error::data/sources.json: an Echap source without an id", printed)
        self.assertNotIn("Traceback", printed)

    def test_main_rejects_unreadable_input(self):
        code, printed = self.run_main([HASHES], {"format": 1, "lists": [{"x": True}]}, GOOD_OUT)
        self.assertEqual(code, 1)
        self.assertIn("::error::", printed)


class Workflow(unittest.TestCase):
    def test_lists_yml_echap_step_calls_check_echap(self):
        for workflow in ("lists.yml", "lists-dry-run.yml"):
            text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
            self.assertNotIn("Echap in both lists", text, workflow)
            self.assertNotIn("bare_platform_domains", text, workflow)
            self.assertEqual(step_lines(workflow, STEP), ["      - name: %s" % STEP, "        run: " + COMMAND])
            names = re.findall(r"^      - name: (.+)$", text, re.M)
            i = names.index(STEP)
            # Plan 5c Task FP-4: the false-positive exit gate sits between the build and this step.
            self.assertEqual((names[i - 2], names[i - 1], names[i + 1]),
                             ("build lists", "false-positive exit gate", "NOTICE covers the built lists"))

    def test_fdd_names_the_echap_step_as_lists_yml_does(self):
        text = (WORKFLOWS / "lists.yml").read_text(encoding="utf-8")
        name = re.search(r"^      - name: (.+)\n        run: python3 -I scripts/check_echap\.py ", text, re.M).group(1)
        self.assertEqual(name, STEP)
        legal = LEGAL.read_text(encoding="utf-8")
        start = legal.index("\n3. **Cambios de licencia de las fuentes.**")
        review = re.sub(r"\s+", " ", legal[start:legal.index("\n4. **", start)])
        # The lawyer's literal (amendment 70, I-3), with the step's new name (§81.3.2).
        self.assertIn(
            "Si cambia la licencia o el README pasa a declarar fuentes ajenas, `echap-stalkerware-hashes` sale de "
            "`data/sources.json` (suspensión; condición (g) de su ficha, §9). La suspensión exige editar también "
            "el paso «%s» de `.github/workflows/lists.yml`, que exige esa entrada y falla si falta; hasta que se "
            "edite, la publicación de las listas se detiene (falla cerrada, sin publicar datos de Echap)." % name,
            review)
        self.assertNotIn("echap-stalkerware-domains", review)
        self.assertNotIn("las dos entradas", review)
        self.assertNotIn("«stalkerware-indicators (C2 domains)»", review)
        self.assertIn("que pasa a «stalkerware-indicators (hashes)»)", review)


if __name__ == "__main__":
    unittest.main()
