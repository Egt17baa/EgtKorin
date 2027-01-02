#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_echap.py: Echap's data is published only in the list `stalkerware`, without the apps its card
excludes, and is checked by the «Echap source» step of lists.yml and lists-dry-run.yml."""
import contextlib
import hashlib
import io
import json
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_echap as ce  # noqa: E402
import package_certificate  # noqa: E402
import publish_lists as pl  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
LEGAL = ROOT / "docs" / "legal" / "fuentes-de-datos.md"
REPO = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/"
# samples.csv comes from a fixed commit (a made-up one here), and the names to leave out from the branch.
ECHAP, MASTER = REPO + "c0" * 20 + "/", REPO + "master/"
SPY = {"id": "echap-stalkerware", "kind": "stalkerware", "format": "hashes-csv", "column": "SHA256",
       "url": ECHAP + "samples.csv", "name": "Echap stalkerware-indicators", "license": "CC-BY-4.0",
       "exclude_apps": {"column": "App", "names_from": MASTER + "watchware.yaml", "names_also": [ce.name_hash("familia")],
                        "min_names": 1, "min_packages": 1},
       "pair_columns": {"package": "Package Name", "certificate": "Certificate"},
       "reviewed_names": sorted(map(ce.name_hash, ("Uno", "Dos", "Con clave de prueba", "Otro nombre", "Sin paquete", "N",
                                                   "Sin nombre conocido")))}
DOMAINS = {"id": "echap-stalkerware-domains", "kind": "malware", "format": "domains",
           "url": ECHAP + "generated/hosts", "name": "Echap stalkerware-indicators (C2 domains)",
           "license": "CC-BY-4.0"}
ESET = {"id": "eset-malware-ioc", "kind": "hashes", "format": "hashes",
        "url": "https://github.com/eset/malware-ioc/archive/refs/heads/master.zip", "name": "ESET malware-ioc",
        "license": "BSD-2-Clause"}
CERT = {"id": "cert-polska", "kind": "phishing", "format": "domains",
        "url": "https://hole.cert.pl/domains/v2/domains.txt", "name": "CERT Polska Warning List (NASK-PIB)",
        "license": "LicenseRef-CERT-Polska-Warning-List"}
STEP = "Echap source"
COMMAND = ('python3 -I scripts/check_echap.py --sources data/sources.json --manifest "$RUNNER_TEMP/out/manifest.json" '
           '--build-out "$RUNNER_TEMP/build.out" --downloads "$RUNNER_TEMP/downloads" --notice NOTICE '
           '--public-test-certificates data/certificados-publicos-de-prueba.txt --publish "$PUBLISH"')
NOTICE = "- Lista de ejemplo -\n  https://github.com/AssoEchap/stalkerware-indicators - licensed under CC BY 4.0\n"

CARD_OF_ROWS = object()  # a card that says the SHA-256 of the download


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def cert(n):
    return hashlib.sha1(b"certificado %d" % n).hexdigest()


# One row per case: hash, package, certificate, version, app.
ROWS = [
    (sha("uno"), "com.example.uno", cert(1).upper(), "1", "Uno"),
    (sha("dos"), "com.example.dos", "", "1", "Dos"),
    (sha("prueba"), "com.example.prueba", cert(9), "1", "Con clave de prueba"),
    (sha("control"), "com.example.control", cert(2), "1", "CONTROL"),        # by its name, in any case
    (sha("familia"), "com.example.familia", cert(3), "1", "familia"),         # one of names_also
    (sha("paquete"), "com.example.paquete", cert(4), "1", "Otro nombre"),     # by its package
]
KEPT = [sha("uno"), sha("dos"), sha("prueba"), package_certificate.value("com.example.uno", cert(1))]
APPS, PACKAGES, TEST_CERTIFICATES = "Control\n", "com.example.paquete\n", "# de prueba\n%s\n" % cert(9)


def csv_text(rows):
    return "".join(",".join('"%s"' % c for c in r) + "\r\n"
                   for r in [("SHA256", "Package Name", "Certificate", "Version", "App"), *rows])


def khs(values):
    digests = sorted(bytes.fromhex(v) for v in set(values))
    return b"KHS1" + struct.pack("<HHI", 1, 0, len(digests)) + b"".join(digests)


def file_of(kind):
    return "%s-%s.%s" % (kind, "0" * 16, "khs" if kind in ("hashes", "stalkerware") else "kfl")


def manifest(*sources, withheld=()):
    """A manifest with one list per kind of `sources`, each naming its sources as the build does."""
    lists = {}
    for s in sources:
        lists.setdefault(s["kind"], []).append({k: s[k] for k in ("name", "url", "license")})
    doc = {"format": 1, "generated_at": "2026-12-20T00:00:00Z", "lists": [
        {"id": k, "kind": k, "file": file_of(k), "sha256": "0" * 64, "size": 12, "sources": v}
        for k, v in lists.items()]}
    return dict(doc, withheld=list(withheld)) if withheld else doc


def report(*lines):
    return "".join(line + "\n" for line in lines)


GOOD_OUT = report("list hashes entries=73", "source eset-malware-ioc entries=73 skipped=0",
                  "source echap-stalkerware entries=4 skipped=0 not_reviewed=2", "stalkerware files=3 pairs=1 excluded_certificates=1",
                  "stalkerware_in_hashes 0")
HELD_OUT = report("list hashes entries=73", "source eset-malware-ioc entries=73 skipped=0", "held echap-stalkerware",
                  "kind_withheld stalkerware held=echap-stalkerware entries=0 floor=1")


# One of the two legal texts, with its date and version in both languages.
DATED = ("# Aviso\n\n*Versión de 2027-01-02. Se aplica a EgtKorin desde la versión v1.0.0.*\n\n---\n\n# Notice\n\n"
         "*Version of 2027-01-02. It applies to EgtKorin from version v1.0.0.*\n")


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def run_main(self, sources=(SPY, ESET, CERT), m=None, out=GOOD_OUT, notice=NOTICE, values=None, rows=ROWS,
                 apps=APPS, packages=PACKAGES, certificates=TEST_CERTIFICATES, card=CARD_OF_ROWS, publish="true",
                 notice_text=DATED, policy=DATED):
        """(exit code, printed lines) of the step over a build folder made of the arguments; None = no such file. Without
        `card`, one that says the SHA-256 of the download."""
        d = Path(tempfile.mkdtemp(dir=self.dir))
        (d / "downloads").mkdir()
        text = rows if rows is None or isinstance(rows, str) else csv_text(rows)
        if card is CARD_OF_ROWS:
            value = hashlib.sha256((text or "").encode("utf-8", "surrogateescape")).hexdigest()
            card = "(SHA-256 del archivo: `%s`) (SHA-256 of the file: `%s`)" % (value, value)
        (d / "sources.json").write_text(json.dumps({"version": 1, "sources": list(sources)}), encoding="utf-8")
        m = manifest(*sources) if m is None else m
        (d / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
        for name, content in (("build.out", out), ("NOTICE", notice), ("certificados.txt", certificates),
                              ("downloads/echap-stalkerware", text), ("card.md", card),
                              ("aviso-legal.md", notice_text), ("privacidad.md", policy),
                              ("downloads/echap-stalkerware.apps", apps),
                              ("downloads/echap-stalkerware.packages", packages)):
            if content is not None:
                (d / name).write_bytes(content.encode("utf-8", "surrogateescape"))
        data = values if isinstance(values, bytes) else khs(KEPT if values is None else values)
        (d / file_of("stalkerware")).write_bytes(data)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stdout):
            code = ce.main(["--sources", str(d / "sources.json"), "--manifest", str(d / "manifest.json"),
                            "--build-out", str(d / "build.out"), "--downloads", str(d / "downloads"),
                            "--notice", str(d / "NOTICE"), "--public-test-certificates", str(d / "certificados.txt"),
                            "--card", str(d / "card.md"), "--texts", str(d), "--publish", publish])
        printed = stdout.getvalue()
        # Ids, kinds and counts only: never a value, a package, a certificate nor the name of an app.
        for word in [c for r in ROWS for c in (r[0], r[1], r[4]) if c] + [cert(n) for n in range(10)] + ["Nueva", "Traceback"]:
            self.assertNotIn(word, printed)
        return code, printed.splitlines()

    def fails(self, *words, **kw):
        code, printed = self.run_main(**kw)
        self.assertEqual(code, 1, printed)
        errors = [line for line in printed if line.startswith("::error::")]
        self.assertTrue(any(all(w in e for w in words) for e in errors), (words, printed))
        return errors

    def passes(self, **kw):
        code, printed = self.run_main(**kw)
        self.assertEqual(code, 0, printed)
        return printed


class LegalTexts(Base):
    """Nothing is published while a text that goes with the lists is a draft or has a date not filled in."""
    DRAFT = DATED.replace(DATED.split("\n")[2], "*Borrador. Todavía no está en vigor.*")

    def refused(self, file, **kw):
        errors = self.fails(file, "nothing is published", **kw)
        self.assertEqual(len(errors), 1, errors)
        # A rehearsal says the same, and goes on.
        code, printed = self.run_main(publish="false", **kw)
        self.assertEqual(code, 0, printed)
        self.assertIn(errors[0].replace("::error::", "::warning::"), printed)

    def test_a_draft(self):
        self.refused("aviso-legal.md", notice_text=self.DRAFT)
        self.refused("privacidad.md", policy=self.DRAFT)
        for word in ("borrador", "BORRADOR", "draft", "DRAFT"):
            self.refused("privacidad.md", policy=DATED + "Es un %s todavía.\n" % word)
        self.refused("privacidad.md", policy=DATED.replace("*Version of 2027-01-02. It applies", "*Draft. It applies"))

    def test_without_the_source_too(self):
        alone = dict(sources=(ESET, CERT), notice="", rows=None, apps=None, packages=None,
                     out=report("source eset-malware-ioc entries=73 skipped=0"))
        self.passes(**alone)
        self.refused("aviso-legal.md", notice_text=self.DRAFT, **alone)

    def test_a_date_that_is_not_there(self):
        for bad in ("AAAA-MM-DD", "YYYY-MM-DD", "2027-13-02", "pronto"):
            self.refused("aviso-legal.md", notice_text=DATED.replace("2027-01-02", bad))
        self.refused("aviso-legal.md", notice_text=DATED.replace("de 2027-01-02", "de 2027-01-03"))
        for day in ("2099-01-01", "2026-12-31", "0001-01-01"):
            self.refused("aviso-legal.md", notice_text=DATED.replace("2027-01-02", day))
        self.refused("aviso-legal.md", notice_text=DATED + "Cambió el AAAA-MM-DD.\n")
        self.refused("aviso-legal.md", notice_text=DATED.split("---")[0])
        self.refused("aviso-legal.md", notice_text=None)

    def test_a_gap_in_the_card(self):
        good = "(SHA-256 del archivo: `%s`) (SHA-256 of the file: `%s`)" % ((sha(csv_text(ROWS)),) * 2)
        # Forms of a line and texts that the build fills in are no gaps.
        forms = " `retirada:<AAAA-MM-DD>-<n>` `AAAA-MM-DD` es la fecha; published on AAAA-MM-DD; see NOTICE"
        self.passes(card=good + forms)
        self.refused("card.md", card=good + forms + " volvió el\n  AAAA-MM-DD en su lista")

    def test_the_real_ones(self):
        # Drafts today: whoever dates them sees this pass.
        problems = ce.text_problems(ROOT / "docs" / "legal", ce.CARD)
        drafts = [f for f in ce.TEXTS if "*Borrador." in (ROOT / "docs" / "legal" / f).read_text(encoding="utf-8")]
        self.assertEqual([p.split(":")[0] for p in problems], drafts)


class CheckEchap(Base):
    def test_no_echap_source_passes_if_the_manifest_names_none(self):
        self.assertEqual(self.passes(sources=(ESET, CERT), notice="", rows=None, apps=None, packages=None,
                                     out=report("source eset-malware-ioc entries=73 skipped=0")), [])

    def test_no_echap_source_but_named_in_the_manifest_fails(self):
        for kind in ("stalkerware", "hashes", "malware"):
            self.fails("manifest", "no Echap source", sources=(ESET, CERT), m=manifest(dict(SPY, kind=kind), ESET, CERT))
        # A list of the kind apart that no source of ours fills is nobody's either.
        other = dict(ESET, kind="stalkerware")
        self.fails("manifest", "stalkerware", sources=(ESET, CERT), m=manifest(other, ESET, CERT))

    def test_one_source_of_kind_stalkerware_passes(self):
        self.assertEqual(self.passes(), ["source echap-stalkerware entries=4 skipped=0 not_reviewed=2"])

    def test_echap_in_another_kind_fails(self):
        for kind in ("hashes", "malware", "phishing", "ads", "trackers"):
            bad = dict(DOMAINS, kind=kind)
            for sources in ((SPY, bad, ESET, CERT), (bad, ESET, CERT)):
                self.fails("kind " + kind, "Echap", sources=sources)

    def test_two_sources_fail(self):
        other = dict(SPY, id="echap-two", url=ECHAP + "other.csv")
        self.fails("one Echap source", "2", sources=(SPY, other, ESET, CERT))

    def test_echap_found_by_url_prefix_not_by_name(self):
        renamed = dict(SPY, name="stalkerware-indicators")
        self.passes(sources=(renamed, ESET, CERT))
        lookalike = dict(SPY, url="https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators-x/master/x")
        self.fails("manifest", "stalkerware", sources=(lookalike, ESET, CERT))

    def test_echap_is_found_at_any_commit_or_branch(self):
        for ref in ("0123456789abcdef" * 2 + "01234567", "c0" * 20, "c0c0c0c", "master", "refs/heads/master", "research"):
            url = REPO + ref + "/samples.csv"
            at = dict(SPY, url=url)
            self.assertEqual(ce.echap_sources([ESET, at]), [at], ref)
            self.passes(sources=(at, ESET, CERT))
            # Every check of the step still sees it: its list, what it may not have, and a manifest that names it alone.
            self.fails("kind hashes", "Echap", sources=(dict(at, kind="hashes"), ESET, CERT))
            self.fails("excluded", "1 value", sources=(at, ESET, CERT), values=[*KEPT, sha("control")])
            self.fails("manifest", "no Echap source", sources=(ESET, CERT), m=manifest(at, ESET, CERT))
            # A manifest that names another copy than data/sources.json.
            self.fails("manifest", "only source", sources=(at, ESET, CERT), m=manifest(dict(at, url=url + "x"), ESET, CERT))

    def test_echap_is_found_however_its_repository_is_written(self):
        raw = "raw.githubusercontent.com"
        for url in ("https://%s/assoechap/stalkerware-indicators/master/samples.csv" % raw,
                    "https://RAW.GitHubUserContent.com/ASSOECHAP/Stalkerware-Indicators/c0/samples.csv",
                    "https://%s:443//AssoEchap/stalkerware%%2Dindicators/master/samples.csv" % raw,
                    "https://github.com/AssoEchap/stalkerware-indicators/raw/master/samples.csv",
                    "https://github.com/assoechap/stalkerware-indicators/archive/refs/heads/master.zip",
                    "https://www.github.com/AssoEchap/stalkerware-indicators.git/raw/master/samples.csv",
                    "https://codeload.github.com/AssoEchap/stalkerware-indicators/zip/refs/heads/master",
                    "https://api.github.com/repos/AssoEchap/stalkerware-indicators/contents/samples.csv"):
            at = dict(SPY, url=url)
            self.assertEqual(ce.echap_sources([ESET, at]), [at], url)
            self.fails("kind hashes", "Echap", sources=(dict(at, kind="hashes"), ESET, CERT))
            self.fails("manifest", "no Echap source", sources=(ESET, CERT), m=manifest(at, ESET, CERT))
        for url in ("https://%s/AssoEchap/stalkerware-indicators-x/master/x" % raw, "https://[", "", None, 3,
                    "https://%s/x-AssoEchap/stalkerware-indicators/master/x" % raw,
                    "https://listas.example/AssoEchap/stalkerware-indicators/master/samples.csv",
                    "https://notgithub.com/AssoEchap/stalkerware-indicators/master/samples.csv"):
            self.assertEqual(ce.echap_sources([ESET, dict(SPY, url=url)]), [], url)

    def test_the_download_is_the_copy_of_the_card(self):
        line = "(SHA-256 del archivo:\n  `%s`) (SHA-256 of the file: `%s`)\n"
        good, other = sha(csv_text(ROWS)), "0" * 64
        self.passes(card=line % (good, good))
        for card in (line % (other, other), line % (good, other), line % (other, good), "", None, line % (good[:63], good[:63]),
                     line % (good, good) + line % (good, good)):
            errors = self.fails("copy", "card", card=card)
            self.assertEqual(len([e for e in errors if "nothing is published" not in e]), 1, errors)
        # Nothing of it is published on the day it is held, nor without the source.
        self.passes(m=manifest(ESET, CERT, withheld=["stalkerware"]), out=HELD_OUT, rows=None, card="")
        self.passes(sources=(ESET, CERT), card="")
        # Without the argument, as the workflows call it, the card is that of the repository.
        self.assertEqual(ce.CARD, LEGAL)
        self.assertRegex(ce.card_sha256(LEGAL.read_text(encoding="utf-8")), r"\A[0-9a-f]{64}\Z")

    def test_missing_from_the_manifest_or_not_cc_by_fails(self):
        for m in (manifest(ESET, CERT),
                  manifest(dict(SPY, license="CC-BY-SA-4.0"), ESET, CERT),
                  manifest(dict(SPY, kind="hashes"), ESET, CERT),
                  manifest(SPY, dict(SPY, name="again"), ESET, CERT),
                  manifest(SPY, dict(SPY, kind="hashes"), ESET, CERT),       # in its list and in another one
                  manifest(SPY, dict(ESET, kind="stalkerware"), CERT)):      # its list has another source
            self.fails("manifest", "echap-stalkerware", m=m)

    def test_zero_or_repeated_entries_fail(self):
        for out in (GOOD_OUT.replace("entries=4", "entries=0"), GOOD_OUT.replace("source echap", "source other"),
                    GOOD_OUT + "source echap-stalkerware entries=4 skipped=0 not_reviewed=2\n"):
            self.fails("no entries from echap-stalkerware", out=out)

    def test_missing_credit_in_notice_fails(self):
        for notice in ("", "https://github.com/AssoEchap/stalkerware-indicators-old\n", None):
            self.fails("NOTICE", notice=notice)

    def test_excluded_app_in_the_list_fails(self):
        pair = package_certificate.value
        for bad in (sha("control"), sha("familia"), sha("paquete"), pair("com.example.control", cert(2)),
                    pair("com.example.familia", cert(3)), pair("com.example.paquete", cert(4)),
                    pair("com.example.prueba", cert(9))):                    # never a pair of a public test key
            errors = self.fails("excluded", "1 value", values=[*KEPT, bad])
            self.assertEqual(len(errors), 1, errors)
        # A hash shared with an excluded row leaves too, whatever its own row says.
        twice = [*ROWS, (sha("uno"), "com.example.control", cert(2), "2", "Control")]
        self.fails("excluded", "1 value", rows=twice)

    def test_the_other_rows_of_the_package_of_an_excluded_app_are_left_out(self):
        # One taken out by a name of the filter, and one by a name of names_also.
        for package in ("com.example.control", "com.example.familia"):
            other = (sha("otra"), package, cert(5), "2", "Sin nombre conocido")
            for rows in ([*ROWS, other], [other, *ROWS]):
                for bad in (other[0], package_certificate.value(package, cert(5))):
                    self.fails("excluded", "1 value", rows=rows, values=[*KEPT, bad])
        # What is not a package takes out nothing.
        rows = [*ROWS, (sha("vacio"), "", cert(2), "1", "Control"), (sha("sin"), "", "", "1", "Sin paquete")]
        self.passes(rows=rows, values=[*KEPT, sha("sin")])

    def test_what_nobody_has_reviewed_is_left_out(self):
        pair = package_certificate.value
        # Alone or with the package of a reviewed one, and also what only looks like a reviewed name.
        for name in ("Nueva", "uno", "Un\u200bo", "Uno  2", ""):
            for package in ("com.example.nueva", "com.example.uno"):
                rows = [*ROWS, (sha("nueva"), package, cert(7), "1", name)]
                self.passes(rows=rows)
                for bad in (sha("nueva"), pair(package, cert(7))):
                    self.fails("excluded", "1 value", rows=rows, values=[*KEPT, bad])
        # What a row of a reviewed name gives stays, whatever another one says of it.
        for new in ((sha("uno"), "com.example.uno", cert(1), "1", "Nueva"), (sha("dos"), "", "", "1", "Nueva")):
            for rows in ([*ROWS, new], [new, *ROWS]):
                self.passes(rows=rows)
        # But not that of an app that is taken out, however many reviewed names have it.
        both = [*ROWS, (sha("control"), "com.example.uno", "", "1", "Uno")]
        self.fails("excluded", "1 value", rows=both, values=[*KEPT, sha("control")])
        source = dict(SPY, reviewed_names=sorted([*SPY["reviewed_names"], ce.name_hash("CONTROL")]))
        self.fails("excluded", "1 value", sources=(source, ESET, CERT), values=[*KEPT, sha("control")])
        # With no name reviewed, everything is left out.
        for names in ([], None):
            source = {k: v for k, v in dict(SPY, reviewed_names=names).items() if v is not None}
            self.fails("excluded" if names == [] else "cannot check", sources=(source, ESET, CERT))
        self.fails("nobody has reviewed", out=GOOD_OUT.replace(" not_reviewed=2", ""))

    def test_a_row_that_korin_cannot_read_hides_no_other(self):
        def row(name, package, app):
            return csv_text([(sha(name), package, cert(6), "1", app)]).split("\r\n", 1)[1]

        good = csv_text(ROWS)
        head, first = good.split("\r\n", 1)[0] + "\r\n", row("tarde", "com.example.tarde", "Control")
        clean = "".join(row("n%d" % i, "com.example.n%d" % i, "N") for i in range(3000))
        for broken in ('%s,com.example.roto,,1,"Roto\r\n' % sha("roto"),
                       '"%s","com.example.largo","","1","%s"\r\n' % (sha("largo"), "x" * 200000),
                       '%s,com.example.largo,,1,%s\r\n' % (sha("largo"), "x" * 70000),
                       '"%s"x,com.example.roto,,1,Roto\r\n' % sha("roto"), "," * 300 + "\r\n", "a,b\r\n", "# nada\r\n",
                       "\x0b\r\n"):
            for more in ("", clean):
                text = good + broken + more + first
                self.fails("excluded", "1 value", rows=text, values=[*KEPT, sha("tarde")])
                self.passes(rows=text, values=[*KEPT, sha("n0")])
        for text in (head, "\ufeff# nota\r\n\r\n" + good, good.replace("\r\n", "\n"), good.replace('"', "")):
            self.passes(rows=text)
        for bad in (good.replace('"App"', '"App'), good.replace('"App"', '"App","App"'), good.replace('"App"', '"Otra"'),
                    "," * 300 + "\r\n" + good, "x" * 70000 + "," + good, "", "# nada\n"):
            self.fails("cannot check", rows=bad)

    def test_a_byte_that_is_no_text_stops_nothing_and_hides_no_row(self):
        head, rest = csv_text(ROWS).split("\r\n", 1)
        late = csv_text([(sha("tarde"), "com.example.tarde", cert(6), "1", "Control")]).split("\r\n", 1)[1]
        for bad in ('%s,com.example.roto,,1,Roto\udcff\r\n' % sha("roto"), "a,\udcff\r\n", "# \udcff\r\n"):
            text = "\r\n".join((head, bad + rest)) + late
            self.passes(rows=text)
            self.fails("excluded", "1 value", rows=text, values=[*KEPT, sha("tarde")])

    def test_names_are_compared_in_lower_case_as_korin_does(self):
        app = "Stra\xdfe"
        spy = dict(SPY, reviewed_names=sorted([*SPY["reviewed_names"], ce.name_hash(app)]))
        rows = [*ROWS, (sha("calle"), "com.example.calle", "", "1", app)]
        kw = {"sources": (spy, ESET, CERT), "rows": rows, "values": [*KEPT, sha("calle")]}
        self.passes(apps=APPS + "STRASSE\n", **kw)
        self.fails("excluded", "1 value", apps=APPS + "STRA\xdfE\n", **kw)

    def test_a_line_is_split_as_korin_does(self):
        for line, fields in (('a, "b,""c""" ,\xa0d\u3000,', ["a", 'b,"c"', "d", ""]), ('a"b,c', ['a"b', "c"]), ("", [""]),
                             (",", ["", ""]), ('""', [""]), ('"a', None), ('"a"b', None), ('"a" b,c', None), ('a, "b', None), (' "a" ,b', ["a", "b"]),
                             (",".join("a" * 256), ["a"] * 256), (",".join("a" * 257), None), ("a" * 65536, ["a" * 65536]),
                             ("a" * 65537, None), ("\xe1" * 32769, None), ("\u200ba", ["\u200ba"]), ("\x1ca", ["\x1ca"])):
            self.assertEqual(ce.csv_fields(line), fields, line[:40])

    def test_the_list_it_reads_is_the_one_the_manifest_names(self):
        m = manifest(SPY, ESET, CERT)
        own = next(x for x in m["lists"] if x["kind"] == "stalkerware")
        # The first one is that same list, by another path.
        for name in ("downloads/../" + own["file"], "x", own["file"] + "\n"):
            own["file"] = name
            self.fails("cannot check", m=m)
        m = manifest(dict(SPY, url=ECHAP + "otra.csv"), ESET, CERT)
        self.fails("manifest", "only source", m=m)

    def test_what_cannot_be_checked_fails(self):
        for kw in ({"rows": None}, {"apps": None}, {"packages": None}, {"apps": "\n"}, {"packages": ""},
                   {"certificates": None}, {"certificates": "# ninguna\n"}, {"values": b"KHS1"},
                   {"values": khs(KEPT)[:-1]}, {"values": b"KFL2" + khs(KEPT)[4:]}):
            self.fails("cannot check", **kw)

    def test_files_in_the_malware_hashes_too_only_warn(self):
        self.assertEqual(self.passes(out=GOOD_OUT.replace("stalkerware_in_hashes 0", "stalkerware_in_hashes 3")), [
            "source echap-stalkerware entries=4 skipped=0 not_reviewed=2",
            "::warning::stalkerware_in_hashes: 3 file(s) of the list are in the malware hashes too"])
        # Nor on the day it is held, when the build does not say it.
        self.assertNotIn("stalkerware_in_hashes", HELD_OUT)

    def test_a_report_that_does_not_say_it_once_fails(self):
        for line in ("stalkerware_in_hashes 0\nstalkerware_in_hashes 0", "stalkerware_in_hashes 1\nstalkerware_in_hashes 0",
                     "stalkerware_in_hashes", "stalkerware_in_hashes -1", "stalkerware_in_hashes 0 0", "", "x"):
            self.fails("stalkerware_in_hashes", out=GOOD_OUT.replace("stalkerware_in_hashes 0", line))

    def test_held_source_passes_with_the_kind_withheld(self):
        m = manifest(ESET, CERT, withheld=["stalkerware"])
        # Nothing of it is published that day: its download and its filter may be missing.
        self.assertEqual(self.passes(m=m, out=HELD_OUT, rows=None, apps=None, packages=None), [])
        self.fails("held", "withheld", m=manifest(ESET, CERT), out=HELD_OUT)
        self.fails("held", "names it", out=HELD_OUT)
        self.fails("held", "names it", m=manifest(dict(SPY, kind="hashes"), ESET, CERT, withheld=["stalkerware"]),
                   out=HELD_OUT)
        # A hold of another source, or an old line with a reason, is no hold of this one.
        self.fails("manifest", m=m, out=HELD_OUT.replace("held echap-stalkerware", "held eset-malware-ioc"))
        self.fails("manifest", m=m, out=HELD_OUT.replace("held echap-stalkerware\n", "held echap-stalkerware gone\n"))

    def test_skipped_rows_only_warn(self):
        self.assertEqual(self.passes(out=GOOD_OUT.replace("entries=4 skipped=0", "entries=4 skipped=7")), [
            "source echap-stalkerware entries=4 skipped=7 not_reviewed=2",
            "::warning::echap-stalkerware: 7 CSV rows skipped (shape drift upstream?)"])

    def test_notes_without_cc_by_sentence_fail(self):
        sources, m = [SPY, ESET], manifest(SPY, ESET)
        for notes in (pl.release_body("o/r"), ""):
            got = ce.check_echap(sources, m, GOOD_OUT, notes, NOTICE, lambda s, item: 0, lambda s: True)
            self.assertEqual(len(got), 1, got)
            self.assertIn("CC_BY_SENTENCE", got[0])

    def test_source_without_id_is_an_error(self):
        for bad in ({k: v for k, v in SPY.items() if k != "id"}, dict(SPY, id=None), dict(SPY, id=3)):
            self.fails("without an id", sources=(bad, ESET, CERT))

    def test_the_notes_are_those_publish_lists_would_write(self):
        # A phishing list from another source makes them (and so this step) fail, with no Echap source as well.
        other = dict(CERT, id="et-open-phishing", url="https://rules.emergingthreats.net/x.rules",
                     license="BSD-3-Clause")
        for sources in ((SPY, ESET, CERT, other), (ESET, CERT, other)):
            self.fails("withdrawal note", sources=sources)

    def test_unreadable_input_fails(self):
        self.fails("cannot read the inputs", m={"format": 1, "lists": [{"x": True}], "x": 1.5e999})
        self.fails("cannot read the inputs", m=[])


class Workflow(unittest.TestCase):
    def test_lists_yml_echap_step_calls_check_echap(self):
        for workflow in ("lists.yml", "lists-dry-run.yml"):
            text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
            self.assertNotIn("bare_platform_domains", text, workflow)
            self.assertNotIn("Echap hashes source", text, workflow)
            lines = text.splitlines()
            start = lines.index("      - name: %s" % STEP)
            end = next(i for i in range(start + 1, len(lines)) if re.match(r"^      (- |#)", lines[i]))
            self.assertEqual(lines[start:end], ["      - name: %s" % STEP, "        run: " + COMMAND])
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
        self.assertIn(
            "Si cambia la licencia o el README pasa a declarar fuentes ajenas, `echap-stalkerware-hashes` sale de "
            "`data/sources.json` (suspensión; condición (g) de su ficha, §9). El paso «%s» de "
            "`.github/workflows/lists.yml` admite que no haya ninguna fuente de Echap, y entonces exige que el "
            "manifiesto no nombre ninguna: las demás listas se publican, sin datos de Echap." % name, review)
        self.assertNotIn("echap-stalkerware-domains", review)
        self.assertNotIn("la publicación de las listas se detiene", review)


if __name__ == "__main__":
    unittest.main()
