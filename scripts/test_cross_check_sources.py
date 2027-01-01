#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests of scripts/cross_check_sources.py (plan 5c Task FP-4): the exit gate, its canaries and vectors, the
must-have shorteners, never-block's additions, the cross-check and the measurement, and the gate's place in
lists.yml and lists-dry-run.yml.

A failing assertion here never prints a name of fp0_regression.tsv, only its truncated SHA-256 (the logs of
the `scripts` job are public)."""
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cross_check_sources as ccs  # noqa: E402

ROOT = HERE.parent
DATA = ROOT / "data"
WORKFLOWS = ROOT / ".github" / "workflows"
VECTORS = HERE / "testdata" / "fp_vectors.tsv"

# The rules of the real public suffix list (publicsuffix.org, 2026-12-20) that the names of fp0_regression.tsv, the
# fixed canaries and APP_AND_SYSTEM_HOSTS fall under; the test needs no download.
REAL_PSL_RULES = ("co com es fi fr in io it jp live me ms net org pl ru site uk us gov ac.uk co.uk gob.es "
                  "amplifyapp.com ind.in myjino.ru servebbs.org torino.it yolasite.com za.com *.ewp.live "
                  "github.io githubusercontent.com googleapis.com pages.dev").split()
REAL_PSL = ("// ===BEGIN ICANN DOMAINS===\n%s\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n"
            "// ===END PRIVATE DOMAINS===\n" % "\n".join(REAL_PSL_RULES)).encode()
FIXTURE_PSL = b"// ===BEGIN ICANN DOMAINS===\ncom\nnet\nes\ngob.es\ntest\n// ===END ICANN DOMAINS===\n" \
              b"// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n"


def repo_context():
    """The gate's inputs from the repository's own data (as lists.yml passes them) and REAL_PSL."""
    hosting = ccs.read_names((DATA / "alojamientos.txt").read_text(encoding="utf-8"), "hosting")
    return dict(
        psl_dat=REAL_PSL,
        hosting=hosting | ccs.read_first_field((DATA / "plataformas-multiusuario.txt").read_text(encoding="utf-8"),
                                               "tenancy", 3),
        never_block=ccs.read_names((DATA / "never-block.txt").read_text(encoding="utf-8"), "never-block"),
        brand_official=ccs.read_brand_official((DATA / "marcas.json").read_text(encoding="utf-8")),
        exact_user_content=ccs.read_names((DATA / "alojamientos-exactos.txt").read_text(encoding="utf-8"), "exact"),
        restricted=ccs.read_restricted((DATA / "sufijos-restringidos.txt").read_text(encoding="utf-8")),
        false_positives=ccs.read_first_field((DATA / "falsos-positivos.txt").read_text(encoding="utf-8"), "fp", 4))


def fixture_context(**over):
    ctx = dict(psl_dat=FIXTURE_PSL, hosting={"pages.dev"}, never_block={"protegido.test"},
               brand_official={"marca.test"}, exact_user_content={"sitio-exacto.test"},
               restricted=["tld:gov", "cc2:gob"], false_positives={"retirado.test"})
    ctx.update(over)
    return ctx


def dump(directory, kind, lines):
    Path(directory, "%s.txt" % kind).write_text("".join(l + "\n" for l in sorted(lines)), encoding="ascii")


def gate(directory, entries, popularity=None, **over):
    dump(directory, "phishing", entries)
    return ccs.output_gate(directory, popularity=popularity, **fixture_context(**over))


class OutputGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def rules_of(self, entries, popularity=None, **over):
        return {(n, r) for _, n, r in gate(self.dir, entries, popularity, **over)}

    def test_output_gate_catches_rule_1(self):
        self.assertEqual(self.rules_of(["com", "||gob.es^", "github.io", "pages.dev", "x.pages.dev"]),
                         {("com", "1"), ("gob.es", "1"), ("github.io", "1"), ("pages.dev", "1")})

    def test_output_gate_catches_rule_1_suffix_above_a_shared_name(self):
        # An exact entry on the parent blocks only that name, so it stays, as in korin.
        psl = FIXTURE_PSL.replace(b"github.io\n", b"github.io\nsitios.casa.test\n*.region.nube.test\n")
        parents = ["casa.test", "nube.test", "region.nube.test", "uno.test", "tres.test"]
        over = dict(psl_dat=psl, hosting={"blogs.uno.test"}, exact_user_content={"fotos.tres.test"})
        self.assertEqual(self.rules_of(["||%s^" % p for p in parents], **over), {(p, "1") for p in parents})
        # The rule `*.region.nube.test` makes `www.region.nube.test`, the pair of that name, a suffix.
        self.assertEqual(self.rules_of(parents, **over), {("region.nube.test", "1")})
        self.assertEqual(self.rules_of(["||otra.test^", "||ana.blogs.uno.test^", "||ana.fotos.tres.test^"], **over), set())

    def test_output_gate_catches_rule_1b(self):
        self.assertEqual(self.rules_of(["23.109.87.170", "0x7f.1", "2130706433", "uno.test"]),
                         {("23.109.87.170", "1b"), ("0x7f.1", "1b"), ("2130706433", "1b")})

    def test_output_gate_catches_rule_2(self):
        self.assertEqual(self.rules_of(["sitio-exacto.test", "x.sitio-exacto.test"]), {("sitio-exacto.test", "2")})

    def test_output_gate_catches_rule_3(self):
        self.assertEqual(self.rules_of(["login.protegido.test", "||protegido.test^", "marca.test", "marca-login.test"]),
                         {("login.protegido.test", "3"), ("protegido.test", "3"), ("marca.test", "3")})

    def test_official_brand_domain_in_a_danger_list_fails_the_gate(self):
        # No official brand domain in a danger list of the snapshot, as itself or a subdomain.
        self.assertEqual(self.rules_of(["www.marca.test"]), {("www.marca.test", "3")})

    def test_output_gate_catches_rule_4(self):
        self.assertEqual(self.rules_of(["x.gov", "ayto.gob.es", "gob.example"]), {("x.gov", "4"), ("ayto.gob.es", "4")})

    def test_output_gate_catches_rule_5(self):
        self.assertEqual(self.rules_of(["login.famosa.test", "otra.test"], popularity=["www.famosa.test"]),
                         {("login.famosa.test", "5")})

    def test_output_gate_catches_rule_7(self):
        self.assertEqual(self.rules_of(["a.retirado.test", "noretirado.test"]), {("a.retirado.test", "7")})

    def test_output_gate_catches_rule_7_suffix_above_withdrawn_name(self):
        # FP-5c; korin's fp.rs, `rule7_parents`: a suffix entry above a line of rule 7 would block
        # the withdrawn name again, so it goes too; an exact entry on the parent stays, as in korin.
        fps = {"sub.empresa.test"}
        self.assertEqual(self.rules_of(["||empresa.test^"], false_positives=fps), {("empresa.test", "7")})
        self.assertEqual(self.rules_of(["empresa.test", "||otra.empresa.test^"], false_positives=fps), set())
        rules = ccs.Rules(ccs.read_psl(FIXTURE_PSL), false_positives={"a.b.empresa.test"})
        self.assertEqual(rules.rule("b.empresa.test", True), "7")
        self.assertEqual(rules.rule("empresa.test", True), "7")
        self.assertIsNone(rules.rule("empresa.test", False))

    def test_the_www_pair_of_a_withdrawn_name_is_a_line_listed_again(self):
        rules = ccs.Rules(ccs.read_psl(FIXTURE_PSL), false_positives={"www.empresa.test"})
        self.assertEqual(rules.rule7_lines("empresa.test"), {"www.empresa.test"})
        self.assertEqual(rules.rule7_lines("mail.empresa.test"), set())

    def test_www_pair_is_the_engines(self):
        for name, pair in (("a.test", "www.a.test"), ("www.a.test", "a.test"), ("www.www.a.test", None),
                           ("www.com", "www.www.com"), ("www.www.com", "www.com"), ("com", None),
                           ("wwwa.test", "www.wwwa.test")):
            self.assertEqual(ccs.www_pair(name), pair, name)

    def test_a_canary_is_matched_by_the_www_pair_of_an_entry(self):
        for entry, canary, hit in (("www.marca.test", "marca.test", True), ("marca.test", "www.marca.test", True),
                                   ("marca.test", "mail.marca.test", False),
                                   ("www.www.marca.test", "marca.test", False)):
            Path(self.dir, "phishing.txt").write_text(entry + "\n", encoding="utf-8")
            want = [("phishing", canary)] if hit else []
            self.assertEqual(ccs.canary_hits(self.dir, {canary}), want, (entry, canary))

    def test_output_gate_agrees_with_fp_vectors(self):
        # The shared vectors of FP-1 (also read by korin-cli's fp_vectors_tsv_agrees): the danger kinds.
        ctx = dict(psl=[], hosting=set(), tenancy=set(), never_block=set(), brand=set(), exact=set(),
                   restricted=[], false_positive=set(), popular=[])
        vectors = []
        for line in VECTORS.read_text(encoding="utf-8").splitlines():
            if line.startswith("#") or not line:
                continue
            f = line.split("\t")
            if f[0].startswith("@"):
                key = f[0][1:].replace("-", "_")
                key = {"never_block": "never_block"}.get(key, key)
                getattr(ctx[key], "append" if isinstance(ctx[key], list) else "add")(f[1])
            else:
                vectors.append(f)
        psl = ("// ===BEGIN ICANN DOMAINS===\n%s\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n"
               "// ===END PRIVATE DOMAINS===\n" % "\n".join(ctx["psl"])).encode()
        rules = ccs.Rules(ccs.read_psl(psl), ctx["hosting"] | ctx["tenancy"], ctx["never_block"], ctx["brand"],
                          ctx["exact"], ctx["restricted"], ctx["false_positive"], ctx["popular"])
        checked, wrong = 0, []
        for entry, kind, want in vectors:
            if kind not in ccs.DANGER_KINDS:
                continue
            suffix = entry.startswith("||") and entry.endswith("^")
            got = rules.rule(entry[2:-1] if suffix else entry, suffix) or "-"
            checked += 1
            if got != want:
                wrong.append((entry, got, want))
        self.assertGreater(checked, 40)
        self.assertEqual(wrong, [])

    def test_output_gate_without_popularity_says_rule_5_unchecked(self):
        self.assertEqual(self.rules_of(["famosa.test"]), set())
        out = run_gate_cli(self.dir, ["famosa.test"], pending=True)
        self.assertEqual(out[0], 0, out)
        self.assertIn("gate rule=5 unchecked: popularity list pending", out[1])


def write_inputs(d):
    """The control's files of a gate run on the fixture."""
    files = {"psl": FIXTURE_PSL.decode(), "never-block": "protegido.test\n",
             "brands": json.dumps({"version": 1, "brands": [{"id": "m", "tokens": ["marca"],
                                                             "domains": ["marca.test"]}]}),
             "tenancy": "plataforma.test\thttps://plataforma.test/\t2026-12-20\n",
             "exact": "sitio-exacto.test\n", "restricted": "tld:gov\ncc2:gob\n",
             "fp": "retirado.test\t2026-12-20\tretirada:2026-12-20-1\tx\n",
             "exceptions": "# Una línea no es una valoración del dominio.\nexcepcion.test\ncuenta.servicio.test\n",
             "canaries": "protegido.test\nmarca.test\n", "regression": "name\texpected_rule\tcrux_2026_11\n"
                                                                       "fabricada.test\t5\tnone\n"}
    for k, v in files.items():
        Path(d, k).write_text(v, encoding="utf-8")
    return files


def write_manifest(path, published=("phishing", "shorteners", "hosting"), withheld=()):
    """A built manifest.json as the gate reads it: the kinds of `lists`, and `withheld`."""
    doc = {"format": 1, "generated_at": "2026-12-20T00:00:00Z",
           "lists": [{"kind": k, "file": "%s-0000000000000000.kfl" % k, "sha256": "0" * 64, "size": 1,
                      "sources": []} for k in published]}
    if withheld:
        doc["withheld"] = list(withheld)
    Path(path).write_text(json.dumps(doc), encoding="utf-8")


def run_gate_cli(d, entries, pending=False, popularity=None, shorteners=None, regression=None,
                 skip_dumps=(), extra_dumps=None):
    inputs = Path(d, "in")
    inputs.mkdir(exist_ok=True)
    write_inputs(inputs)
    if regression is not None:
        Path(inputs, "regression").write_text(regression, encoding="utf-8")
    dump_dir = Path(d, "dump")
    dump_dir.mkdir(exist_ok=True)
    for kind, lines in (("phishing", entries), ("hosting", ["||pages.dev^"]),
                        ("shorteners", ccs.MUST_HAVE_SHORTENERS if shorteners is None else shorteners)):
        if kind not in skip_dumps:
            dump(dump_dir, kind, lines)
    for kind, lines in (extra_dumps or {}).items():
        dump(dump_dir, kind, lines)
    if not Path(d, "manifest.json").exists():
        write_manifest(Path(d, "manifest.json"))
    argv = ["gate", "--dump", str(dump_dir), "--manifest", str(Path(d, "manifest.json")), "--psl",
            str(inputs / "psl"), "--never-block",
            str(inputs / "never-block"), "--brands", str(inputs / "brands"), "--tenancy", str(inputs / "tenancy"),
            "--exact-user-content", str(inputs / "exact"), "--restricted", str(inputs / "restricted"),
            "--false-positives", str(inputs / "fp"), "--canaries", str(inputs / "canaries"),
            "--regression", str(inputs / "regression"), "--ads-trackers-exceptions", str(inputs / "exceptions")]
    if pending:
        argv.append("--popularity-pending")
    else:
        Path(inputs, "crux").write_text("origin,rank\n" + "".join("https://%s,1000\n" % h for h in popularity or ()),
                                        encoding="utf-8")
        argv += ["--popularity", str(inputs / "crux"), "--popularity-top", "1000000"]
    lines = []
    rc = ccs.main(argv, out=lines.append)
    return rc, "\n".join(lines)


class GateCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_danger_list_with_a_protected_name_fails_the_build(self):
        rc, out = run_gate_cli(self.dir, ["estafa.test", "login.protegido.test"], pending=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-hit phishing rule=3 sha256=%s" % ccs.sha12("login.protegido.test"), out)
        self.assertNotIn("protegido", out)  # only kind, rule and truncated SHA-256, never the name
        self.assertIn("gate failed problems=1", out)
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("gate ok problems=0", out)

    def test_canary_in_a_danger_list_fails_the_build_and_uploads_nothing(self):
        # A canary only a broken control lets through: the gate fails on it as a canary too, by hash.
        rc, out = run_gate_cli(self.dir, ["||marca.test^"], pending=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-hit phishing rule=canary sha256=%s" % ccs.sha12("marca.test"), out)
        self.assertNotIn("marca", out)
        # A fabricated regression name in that day's popularity file is a canary: rule 5 and canary both fire.
        rc, out = run_gate_cli(self.dir, ["fabricada.test"], popularity=["fabricada.test"])
        self.assertEqual(rc, 1, out)
        self.assertIn("rule=canary", out)
        self.assertIn("rule=5", out)
        # Nothing is uploaded: the gate step of both workflows is before any upload or publish step.
        for wf in ("lists.yml", "lists-dry-run.yml"):
            names = step_names(wf)
            i = names.index(GATE_STEP)
            later = names[i + 1:]
            self.assertTrue(all("upload" not in n and "publish" not in n and "sign" not in n
                                for n in names[:i]), (wf, names[:i]))
            self.assertTrue(any("publish" in n for n in later), (wf, later))

    def test_canaries_include_fp0_names_in_that_days_popularity_file(self):
        rows = ccs.read_regression()
        day = {rows[0][0], rows[1][0], "otra.example"}
        got = ccs.canaries(day)
        self.assertTrue(set(ccs.read_canaries()) <= got)
        self.assertEqual(got - set(ccs.read_canaries()), {rows[0][0], rows[1][0]})
        self.assertEqual(ccs.canaries(None), set(ccs.read_canaries()))

    def test_missing_must_have_shortener_fails_the_build_and_publishes_nothing(self):
        short = [s for s in ccs.MUST_HAVE_SHORTENERS if s != "tr.ee"]
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True, shorteners=short)
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-missing-shortener tr.ee", out)
        self.assertEqual(ccs.must_have_shorteners_missing(set(short) | {"||x.test^"}), ["tr.ee"])
        self.assertEqual(ccs.must_have_shorteners_missing(ccs.MUST_HAVE_SHORTENERS), [])
        # No shorteners dump at all: every one is missing.
        Path(self.dir, "dump", "shorteners.txt").unlink()
        lines = []
        args = ["gate", "--dump", str(Path(self.dir, "dump")), "--manifest", str(Path(self.dir, "manifest.json"))] + [
            x for k in (
            "psl", "never-block", "brands", "tenancy") for x in ("--" + k, str(Path(self.dir, "in", k)))]
        args += ["--exact-user-content", str(Path(self.dir, "in", "exact")), "--restricted",
                 str(Path(self.dir, "in", "restricted")), "--false-positives", str(Path(self.dir, "in", "fp")),
                 "--canaries", str(Path(self.dir, "in", "canaries")), "--regression",
                 str(Path(self.dir, "in", "regression")), "--ads-trackers-exceptions",
                 str(Path(self.dir, "in", "exceptions")), "--popularity-pending"]
        self.assertEqual(ccs.main(args, out=lines.append), 1)
        self.assertEqual(sum(l.startswith("gate-missing-shortener ") for l in lines), len(ccs.MUST_HAVE_SHORTENERS))

    def test_missing_dump_of_a_published_kind_fails_the_gate(self):
        # Review of FP-4, I-2: every danger kind, `shorteners` and `hosting` the manifest publishes has its dump.
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 0, out)
        manifest = Path(self.dir, "manifest.json")
        dump_dir = Path(self.dir, "dump")
        write_manifest(manifest, ("phishing", "malware", "shorteners", "hosting"))
        dump(dump_dir, "malware", ["estafa.test"])
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 0, out)
        for kind in ("phishing", "malware", "shorteners", "hosting"):
            for k in ("phishing", "malware", "shorteners", "hosting"):
                Path(dump_dir, "%s.txt" % k).unlink(missing_ok=True)
            if kind != "malware":
                dump(dump_dir, "malware", ["estafa.test"])
            rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True, skip_dumps=(kind,))
            self.assertEqual(rc, 1, (kind, out))
            self.assertIn("gate-dump missing %s" % kind, out)
            self.assertIn("gate failed", out)
        Path(dump_dir, "malware.txt").unlink(missing_ok=True)
        # An incomplete list is dumped and read like any other.
        doc = json.loads(manifest.read_text(encoding="utf-8"))
        manifest.write_text(json.dumps(dict(doc, incomplete=["phishing"])), encoding="utf-8")
        self.assertEqual(ccs.manifest_kinds(manifest.read_bytes())[1], set())
        # A withheld kind has no dump, and that is no fault.
        write_manifest(manifest, withheld=("malware",))
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 0, out)
        # A dump of a kind the manifest does not publish (withheld, or absent), or a stray file, fails it too.
        dump(Path(self.dir, "dump"), "malware", ["estafa.test"])
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-dump unexpected malware", out)
        Path(self.dir, "dump", "malware.txt").unlink()
        Path(self.dir, "dump", "notes").write_text("x\n", encoding="ascii")
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-dump unexpected other", out)
        Path(self.dir, "dump", "notes").unlink()
        # A manifest that cannot be read, or that gives a kind both published and withheld, fails closed.
        for bad in ("{", json.dumps({"format": 1, "lists": [{"kind": "malware"}], "withheld": ["malware"]})):
            manifest.write_text(bad, encoding="utf-8")
            rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
            self.assertEqual(rc, 1, out)
            self.assertTrue(out.endswith("gate failed: manifest: unreadable") or "both published" in out, out)
        manifest.unlink()
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 0, out)

    def test_fp0_canary_by_the_registrable_domain_of_a_popularity_host(self):
        # Review of FP-4, M-5: CrUX gives many origins as `www.<name>`; the canary compares by R(host), as rule 5.
        regression = "name\texpected_rule\tcrux_2026_11\nfabricada.test\t5\tnone\n"
        rc, out = run_gate_cli(self.dir, ["fabricada.test"], popularity=["www.fabricada.test"], regression=regression)
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-hit phishing rule=canary sha256=%s" % ccs.sha12("fabricada.test"), out)
        rules = ccs.Rules(ccs.read_psl(FIXTURE_PSL))
        with tempfile.TemporaryDirectory() as d:
            Path(d, "r").write_text(regression, encoding="utf-8")
            Path(d, "c").write_text("protegido.test\n", encoding="utf-8")
            self.assertEqual(ccs.canaries({"www.fabricada.test"}, Path(d, "c"), Path(d, "r")), {"protegido.test"})
            self.assertEqual(ccs.canaries({"www.fabricada.test"}, Path(d, "c"), Path(d, "r"), rules.registrable),
                             {"protegido.test", "fabricada.test"})

    def test_must_have_shorteners_include_tr_ee(self):
        self.assertIn("tr.ee", ccs.MUST_HAVE_SHORTENERS)
        self.assertEqual(len(ccs.MUST_HAVE_SHORTENERS), 10)
        own = set()
        for f in ("acortadores.txt", "acortadores-exactos.txt"):
            own |= ccs.read_names((DATA / f).read_text(encoding="utf-8"), f)
        self.assertEqual(ccs.must_have_shorteners_missing(own), [])

    def test_unreadable_input_fails_closed(self):
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True)
        self.assertEqual(rc, 0, out)
        Path(self.dir, "in", "psl").write_text("com\n", encoding="utf-8")
        lines = []
        argv = ["gate", "--dump", str(Path(self.dir, "missing"))] + ["--psl", "x"] * 0
        self.assertNotEqual(ccs.main(argv + ["--manifest", "x", "--psl", str(Path(self.dir, "in", "psl")),
                                             "--never-block", "x",
                                             "--brands", "x", "--tenancy", "x", "--exact-user-content", "x",
                                             "--restricted", "x", "--false-positives", "x",
                                             "--ads-trackers-exceptions", "x", "--popularity-pending"], out=lines.append), 0)
        self.assertTrue(lines and lines[-1].startswith("gate failed"), lines)


class Fp0Regression(unittest.TestCase):
    def test_fp0_regression_has_names_and_expected_rule_only(self):
        text = ccs.REGRESSION_FILE.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertEqual(lines[0], "name\texpected_rule\tcrux_2026_11")
        self.assertNotIn("#", text)
        self.assertEqual(len(lines) - 1, 90)  # FP-0: 37 and 53, never its appendix A
        names = set()
        for line in lines[1:]:
            name, rule, crux = line.split("\t")
            self.assertEqual(ccs.normalise(name), name, ccs.sha12(name))
            self.assertIn(rule, ("1", "1b", "2", "3", "4", "5", "7"), ccs.sha12(name))
            self.assertIn(crux, ("1", "5", "none"), ccs.sha12(name))
            names.add(name)
        self.assertEqual(len(names), 90)
        self.assertEqual(lines[1:], sorted(lines[1:]))  # sorted: the order says nothing of where a name was listed
        with self.assertRaises(ccs.GateError):
            with tempfile.TemporaryDirectory() as d:
                Path(d, "r.tsv").write_text("name\texpected_rule\tcrux_2026_11\tsource\nx.test\t5\tnone\tz\n")
                ccs.read_regression(Path(d, "r.tsv"))

    def test_fp0_regression_vectors_each_removed_by_its_rule(self):
        # The repository's own data and the real PSL's rules, with a fabricated popularity file holding every name
        # (the real CrUX does not see 39 of them: crux_2026_11 keeps that limit in view).
        rows = ccs.read_regression()
        c = repo_context()
        rules = ccs.Rules(ccs.read_psl(c.pop("psl_dat")), popularity=[n for n, _, _ in rows], **c)
        wrong = [ccs.sha12(n) for n, want, _ in rows if rules.rule(n) != want]
        self.assertEqual(wrong, [])
        # And the gate catches every one of them in a danger list, by hash only.
        with tempfile.TemporaryDirectory() as d:
            dump(d, "malware", [n for n, _, _ in rows])
            hits = ccs.output_gate(d, popularity=[n for n, _, _ in rows], **repo_context())
        self.assertEqual(len(hits), 90)
        crux = {}
        for _, _, c2 in rows:
            crux[c2] = crux.get(c2, 0) + 1
        self.assertEqual(crux, {"1": 7, "5": 44, "none": 39})  # FP-0b, without the tenancy file

    def test_every_fixed_canary_is_removed_by_a_rule(self):
        # A canary is a sample of what the control removes, never a forbidden name of its own.
        c = repo_context()
        rules = ccs.Rules(ccs.read_psl(c.pop("psl_dat")), popularity=None, **c)
        self.assertEqual([n for n in ccs.read_canaries() if rules.rule(n) is None], [])


def never_block_text():
    return (DATA / "never-block.txt").read_text(encoding="utf-8")


# data/never-block.txt before FP-4: grouped under one comment each. Every other line is an addition.
NEVER_BLOCK_BEFORE_FP4 = {
    "github.com", "api.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
    "raw.githubusercontent.com", "dns.quad9.net", "one.one.one.one", "cloudflare-dns.com", "f-droid.org",
    "connectivitycheck.gstatic.com", "clients3.google.com", "google.com", "apple.com", "microsoft.com",
    "wikipedia.org", "api.pwnedpasswords.com"}


def additions(text):
    """[(name, the line before it)] of every never-block name that is not in NEVER_BLOCK_BEFORE_FP4."""
    lines = text.splitlines()
    out = []
    for i, line in enumerate(lines):
        s = line.strip()
        if s and not s.startswith("#") and s not in NEVER_BLOCK_BEFORE_FP4:
            out.append((s, lines[i - 1].strip() if i else ""))
    return out


def registrable_addition_problems(text, psl):
    """The additions that are a registrable domain of their own without `# reviewed` on the line before."""
    rules = ccs.Rules(psl)
    return [n for n, before in additions(text)
            if rules.registrable(n) == n and not re.match(r"#.*\breviewed\b", before)]


class NeverBlock(unittest.TestCase):
    def test_never_block_has_app_and_system_hosts(self):
        names = ccs.read_names(never_block_text(), "never-block")
        missing = [h for h in ccs.APP_AND_SYSTEM_HOSTS if h not in names
                   and not any(p in names for p in ccs.proper_parents(h))]
        self.assertEqual(missing, [])
        self.assertLessEqual(len(never_block_text().encode()), 64 * 1024)

    def test_every_never_block_addition_is_justified(self):
        adds = additions(never_block_text())
        self.assertIn("time.android.com", [n for n, _ in adds])
        self.assertEqual([n for n, before in adds if not before.startswith("#")], [])
        bad = never_block_text() + "nuevo.example\n"
        self.assertEqual([n for n, b in additions(bad) if not b.startswith("#")], ["nuevo.example"])

    def test_registrable_never_block_addition_has_reviewed_mark(self):
        psl = ccs.read_psl(REAL_PSL)
        self.assertEqual(registrable_addition_problems(never_block_text(), psl), [])
        bad = never_block_text() + "# a reason\nplay.googleapis.com\n# a reason\nsub.example.com\n"
        self.assertEqual(registrable_addition_problems(bad, psl), ["play.googleapis.com"])
        ok = never_block_text() + "# a reason; reviewed\nplay.googleapis.com\n"
        self.assertEqual(registrable_addition_problems(ok, psl), [])


class Cross(unittest.TestCase):
    def test_cross_reports_never_block_brand_and_app_hosts(self):
        got = ccs.cross({"s": {"github.com", "marca.test", "time.android.com", "estafa.test"}},
                        {"github.com"}, {"marca.test"}, ccs.APP_AND_SYSTEM_HOSTS)
        self.assertEqual(sorted(got), [("s", "github.com", "app-and-system"), ("s", "github.com", "never-block"),
                                       ("s", "marca.test", "brand-official"),
                                       ("s", "time.android.com", "app-and-system")])
        self.assertEqual(ccs.PROTECTED_SETS, ("never-block", "brand-official", "app-and-system"))

    def test_cross_reports_subdomain_of_protected_name(self):
        got = ccs.cross({"a": {"login.marca.test"}, "b": {"x.y.protegido.test", "protegido.test.evil"}},
                        {"protegido.test"}, {"marca.test"}, ())
        self.assertEqual(got, [("a", "login.marca.test", "brand-official"),
                               ("b", "x.y.protegido.test", "never-block")])


class AdsAndTrackersCross(unittest.TestCase):
    """D3: the build applies the normal subtraction (never-block), and the exit gate checks
    that the published ads and trackers lists do not cross never-block, the brands' official domains or
    APP_AND_SYSTEM_HOSTS: no entry is one of those names, and no suffix entry is over one (it would block it)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def hits(self, kind, lines):
        dump(self.dir, kind, lines)
        return ccs.protected_hits(self.dir, {"protegido.test"}, {"marca.test"}, ccs.APP_AND_SYSTEM_HOSTS)

    def test_ads_and_trackers_are_dumped_and_crossed(self):
        self.assertEqual(ccs.CROSSED_KINDS, ("ads", "trackers"))
        self.assertTrue(set(ccs.CROSSED_KINDS) <= set(ccs.DUMPED_KINDS))
        self.assertEqual(sorted(self.hits("ads", ["protegido.test", "anuncio.test"])),
                         [("ads", "protegido.test", "never-block")])
        self.assertEqual(sorted(self.hits("trackers", ["marca.test", "time.android.com"])),
                         [("ads", "protegido.test", "never-block"),
                          ("trackers", "marca.test", "brand-official"),
                          ("trackers", "time.android.com", "app-and-system")])

    def test_no_new_suffix_rule_covers_a_protected_name(self):
        # A suffix rule over a protected name would block it: a hit, whichever set it is in. One under it, or an
        # exact entry above it, blocks only names that are not protected: no hit.
        got = self.hits("trackers", ["||test^", "||android.com^", "||marca.test^", "||x.protegido.test^",
                                     "||rastreo.test^", "githubusercontent.com"])
        self.assertEqual(sorted(got), [("trackers", "android.com", "app-and-system"),
                                       ("trackers", "marca.test", "brand-official"),
                                       ("trackers", "test", "brand-official"),
                                       ("trackers", "test", "never-block")])
        Path(self.dir, "trackers.txt").unlink()
        self.assertEqual(self.hits("ads", ["||x.marca.test^", "y.protegido.test", "||anuncio.test^"]), [])

    def test_ads_or_trackers_crossing_a_protected_name_fails_the_gate(self):
        write_manifest(Path(self.dir, "manifest.json"), ("phishing", "shorteners", "hosting", "ads", "trackers"))
        ok = {"ads": ["||x.marca.test^", "anuncio.test"], "trackers": ["||rastreo.test^"]}
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True, extra_dumps=ok)
        self.assertEqual(rc, 0, out)
        bad = {"ads": ["anuncio.test", "||marca.test^"], "trackers": ["||protegido.test^", "github.com"]}
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True, extra_dumps=bad)
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-hit ads rule=brand-official sha256=%s" % ccs.sha12("marca.test"), out)
        self.assertIn("gate-hit trackers rule=never-block sha256=%s" % ccs.sha12("protegido.test"), out)
        self.assertIn("gate-hit trackers rule=app-and-system sha256=%s" % ccs.sha12("github.com"), out)
        for name in ("marca", "protegido", "github"):
            self.assertNotIn(name, out)  # only kind, set and truncated SHA-256, never the name
        self.assertIn("gate failed problems=3", out)
        # A published ads or trackers list without its dump fails closed.
        Path(self.dir, "dump", "trackers.txt").unlink()
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True, extra_dumps={"ads": ok["ads"]})
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-dump missing trackers", out)

    def test_a_name_of_the_exceptions_file_published_in_ads_or_trackers_fails_the_gate(self):
        # No name of the exceptions file is an entry (name or suffix entry of that name) of the
        # published ads or trackers; a more specific entry is no hit, and danger kinds are not read for it.
        write_manifest(Path(self.dir, "manifest.json"), ("phishing", "shorteners", "hosting", "ads", "trackers"))
        ok = {"ads": ["x.excepcion.test", "anuncio.test"], "trackers": ["||px.excepcion.test^"]}
        rc, out = run_gate_cli(self.dir, ["excepcion.test"], pending=True, extra_dumps=ok)
        self.assertEqual(rc, 0, out)
        bad = {"ads": ["excepcion.test"], "trackers": ["||excepcion.test^"]}
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True, extra_dumps=bad)
        self.assertEqual(rc, 1, out)
        for kind in ("ads", "trackers"):
            self.assertIn("gate-hit %s rule=exception sha256=%s" % (kind, ccs.sha12("excepcion.test")), out)
        self.assertNotIn("excepcion", out)
        self.assertIn("gate failed problems=2", out)

    def test_a_suffix_rule_over_a_name_of_the_exceptions_file_is_a_hit(self):
        # Review of the close of Task 17, C-m1: a suffix entry over a name of the exceptions file (a parent of it)
        # still blocks it, as in protected_hits; an exact entry above it, or any entry under it, does not.
        for kind in ("ads", "trackers"):
            dump(self.dir, kind, ["||test^", "||excepcion.test^", "||sub.excepcion.test^", "otro.test"])
        dump(self.dir, "phishing", ["||test^"])
        got = ccs.exception_hits(self.dir, {"sub.excepcion.test"})
        self.assertEqual(sorted(got), [(k, n) for k in ("ads", "trackers")
                                       for n in ("excepcion.test", "sub.excepcion.test", "test")])
        for kind in ("ads", "trackers"):
            dump(self.dir, kind, ["test", "excepcion.test", "||x.sub.excepcion.test^"])
        self.assertEqual(ccs.exception_hits(self.dir, {"sub.excepcion.test"}), [])
        write_manifest(Path(self.dir, "manifest.json"), ("phishing", "shorteners", "hosting", "ads", "trackers"))
        rc, out = run_gate_cli(self.dir, ["estafa.test"], pending=True,
                               extra_dumps={"ads": ["servicio.test"], "trackers": ["||servicio.test^"]})
        self.assertEqual(rc, 1, out)
        self.assertIn("gate-hit trackers rule=exception sha256=%s" % ccs.sha12("servicio.test"), out)
        self.assertNotIn("servicio", out)
        self.assertIn("gate failed problems=1", out)

    def test_exceptions_file_is_read_whole(self):
        for bad in ("excepcion.test\tmotivo\n", "excepcion.test motivo\n", "*.excepcion.test\n", "excepcion\n"):
            with self.assertRaises(ccs.GateError, msg=bad):
                ccs.read_exceptions(bad)
        self.assertEqual(ccs.read_exceptions("# c\n\nexcepcion.test\n"), {"excepcion.test"})


class Measure(unittest.TestCase):
    def ctx(self):
        c = fixture_context()
        return ccs.Rules(ccs.read_psl(c.pop("psl_dat")), popularity=None, **c)

    def test_measure_reports_hits_per_rule_and_top_bucket(self):
        popularity = [("top.test", 1000), ("mid.test", 50_000), ("far.test", 500_000)]
        r = ccs.measure("src", {"com", "x.gov", "login.protegido.test", "www.top.test", "mid.test", "far.test",
                                "a.retirado.test", "nadie.test"}, popularity, None, self.ctx())
        self.assertEqual(r["per_rule"], {"1": 1, "4": 1, "3": 1, "5": 3, "7": 1})
        self.assertEqual(r["top"], {10_000: 1, 100_000: 2, 1_000_000: 3})
        self.assertEqual(sorted(r["first_100k"]), [("mid.test", 50_000), ("www.top.test", 1000)])
        self.assertEqual(r["rule7_relisted"], ["retirado.test"])  # the line's name, as korin's rule7_relisted
        self.assertIsNone(r["union_rule5"])

    def test_measure_counts_a_suffix_above_a_rule_7_line_as_relisted(self):
        # Review of FP-4, M-3 (korin's `rule7_relisted`): a suffix entry above a line of rule 7
        # lists it again; the report names the line, never the entry above it.
        c = fixture_context(false_positives={"sub.empresa.test", "retirado.test"})
        ctx = ccs.Rules(ccs.read_psl(c.pop("psl_dat")), popularity=None, **c)
        r = ccs.measure("src", {"||empresa.test^", "empresa.test", "nadie.test"}, [], None, ctx)
        self.assertEqual(r["rule7_relisted"], ["sub.empresa.test"])
        self.assertEqual(r["per_rule"], {"7": 1})
        r = ccs.measure("src", {"empresa.test"}, [], None, ctx)
        self.assertEqual(r["rule7_relisted"], [])

    def test_measure_alias_of_the_plan(self):
        # Review of FP-4, M-2: `--measure <id>` (the plan's spelling) is `measure --id <id>`.
        with tempfile.TemporaryDirectory() as d:
            inputs = Path(d, "in")
            inputs.mkdir()
            write_inputs(inputs)
            Path(inputs, "entries").write_text("estafa.test\n||x.retirado.test^\n", encoding="utf-8")
            Path(inputs, "crux").write_text("origin,rank\nhttps://www.famosa.test,1000\n", encoding="utf-8")
            common = ["--entries", str(inputs / "entries"), "--psl", str(inputs / "psl"), "--never-block",
                      str(inputs / "never-block"), "--brands", str(inputs / "brands"), "--tenancy",
                      str(inputs / "tenancy"), "--exact-user-content", str(inputs / "exact"), "--restricted",
                      str(inputs / "restricted"), "--false-positives", str(inputs / "fp"), "--popularity",
                      str(inputs / "crux")]
            got = []
            for i, head in enumerate((["measure", "--id", "src"], ["--measure", "src"], ["--measure=src"])):
                lines = []
                self.assertEqual(ccs.main(head + common + ["--out", str(Path(d, "o%d" % i))], out=lines.append), 0)
                got.append(lines)
            self.assertEqual(got[0], got[1])
            self.assertEqual(got[0], got[2])
            self.assertEqual(json.loads(got[0][0])["source"], "src")

    def test_measure_reports_100k_to_1m_and_twelve_month_union(self):
        months = [["viejo.test"], ["www.otro.test"]] + [[]] * 10
        r = ccs.measure("src", {"far.test", "viejo.test", "a.otro.test", "nadie.test"}, ["far.test"] * 0 +
                        [("far.test", 500_000)], months, self.ctx())
        self.assertEqual(r["from_100k_to_1m"], [("far.test", 500_000)])
        self.assertEqual(r["union_rule5"], 2)
        with tempfile.TemporaryDirectory() as d:
            summary = ccs.write_measure(r, d)
            self.assertEqual(summary["from_100k_to_1m"], 1)
            self.assertIn("far.test", Path(d, "measure-src.tsv").read_text(encoding="utf-8"))
        with self.assertRaises(ccs.GateError):
            ccs.write_measure(r, DATA / "x")


GATE_STEP = "false-positive exit gate"
LIVE_STEP = "live release check"


def step_names(wf):
    return re.findall(r"^      - name: (.+)$", (WORKFLOWS / wf).read_text(encoding="utf-8"), re.M)


def step_text(wf, name):
    text = (WORKFLOWS / wf).read_text(encoding="utf-8")
    start = text.index("      - name: %s\n" % name)
    ends = [i for i in (text.find("\n      - name: ", start + 1), text.find("\n      #", start + 1)) if i >= 0]
    return text[start:min(ends) if ends else len(text)]


class Workflows(unittest.TestCase):
    def test_lists_yml_runs_output_gate_in_dry_run_too(self):
        for wf in ("lists.yml", "lists-dry-run.yml"):
            names = step_names(wf)
            self.assertIn(GATE_STEP, names, wf)
            self.assertEqual(names.index(GATE_STEP), names.index("build lists") + 1, wf)
            step = step_text(wf, GATE_STEP)
            self.assertNotIn("if:", step)  # every run: push, dry run, dispatch and bootstrap alike
            self.assertIn("scripts/cross_check_sources.py gate", step)
            build = step_text(wf, "build lists")
            self.assertIn('--dump-entries "$RUNNER_TEMP/fp-dump"', build)
            self.assertNotIn("/out/fp-dump", build)

    def test_gate_and_korin_use_the_same_popularity(self):
        # Review of FP-4, I-3: since korin takes CrUX (FP-2 Step 6), the gate must take the same file and cut, or rule 5
        # loses its second check; and so must the check of the live release (the item of FP-4 parked until Step 6). In
        # both workflows, the three steps give the same --popularity and --popularity-top, and none is pending.
        def form(step):
            pending = "--popularity-pending" in step
            given = tuple(re.findall(r"--popularity(?:-top)?[ =](\S+)", step))
            return pending, given
        for wf in ("lists.yml", "lists-dry-run.yml"):
            build = (False, ('"$POPULARITY"', "1000000"))
            # Twice in the build: for korin, and for the lists that are kept from before (carry_lists.py).
            self.assertEqual(form(step_text(wf, "build lists")), (False, build[1] * 2), wf)
            for other in (GATE_STEP, LIVE_STEP):
                self.assertEqual(form(step_text(wf, other)), build, (wf, other))
            # The file is the one the fetch named, from the same run, before all three.
            names = step_names(wf)
            self.assertIn('--popularity-env "$GITHUB_ENV"', step_text(wf, "fetch sources"))
            for other in ("build lists", GATE_STEP, LIVE_STEP):
                self.assertLess(names.index("fetch sources"), names.index(other), (wf, other))
        for other in (GATE_STEP, LIVE_STEP):
            for old, new in (('--popularity "$POPULARITY"', '--popularity "$OTHER"'),
                             ("--popularity-top 1000000", "--popularity-top 10000"),
                             ('--popularity "$POPULARITY" --popularity-top 1000000', "--popularity-pending")):
                bad = step_text("lists.yml", other).replace(old, new)
                self.assertNotEqual((False, ('"$POPULARITY"', "1000000")), form(bad), (other, new))

    def test_recovery_publish_still_runs_the_fp_gate(self):
        # `bootstrap` only skips the checks against the previous manifest, never the control nor the gate.
        text = (WORKFLOWS / "lists.yml").read_text(encoding="utf-8")
        users = [n for n in step_names("lists.yml") if "INPUT_BOOTSTRAP" in step_text("lists.yml", n)]
        self.assertEqual(users, ["previous manifest"])
        self.assertNotIn("bootstrap", step_text("lists.yml", GATE_STEP))
        self.assertNotIn("bootstrap", step_text("lists.yml", "build lists"))
        # The gate fails on a protected name whatever the baseline: it reads only the dump and the day's data.
        with tempfile.TemporaryDirectory() as d:
            rc, _ = run_gate_cli(d, ["protegido.test"], pending=True)
        self.assertEqual(rc, 1)
        self.assertIn("bootstrap", text)


if __name__ == "__main__":
    unittest.main()
