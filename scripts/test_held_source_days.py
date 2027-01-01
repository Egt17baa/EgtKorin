#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""A source held for several days, or that cannot be downloaded, end to end: `korin lists build` with the two files the publication really hands from
one day to the next, the --previous-sources file of `plan_publish.py sources` and the source-counts.json of
publish_lists.py. One held source never stops the other lists, and none comes back short as if it were whole, with or
without source-counts.json. Made-up sources and numbers; no network."""
import contextlib
import datetime
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import carry_lists as cl  # noqa: E402
import fetch_sources as fs  # noqa: E402
import publish_lists as pl  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "scripts" / "plan_publish.py"
KORIN = None
PSL = ("// ===BEGIN ICANN DOMAINS===\ncom\ntest\n// ===END ICANN DOMAINS===\n"
       "// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n")
FILES = {
    "never-block.txt": "protegido.test\n",
    "falsos-positivos.txt": "".join(l for l in (ROOT / "data/falsos-positivos.txt").read_text(
        encoding="utf-8").splitlines(True) if l.startswith("#")),
    "exactos.txt": "sitio-exacto.test\n",
    "certificados.txt": "# de prueba\n%s\n" % ("0" * 40),
    "marcas.json": '{"version":1,"brands":[{"id":"prueba","tokens":["prueba"],"domains":["marca-de-prueba.test"]}]}',
    "multiusuario.txt": "plataforma.test\thttps://plataforma.test/docs\t2026-01-01\n",
    "excepciones.txt": "# nada\n",
    "hashes-allow.txt": "",
}


def korin():
    """The korin CLI (KORIN_BIN, or core/target/debug/korin, built on demand), as test_fetch_snapshot.py finds it."""
    global KORIN
    if KORIN is None:
        KORIN = Path(os.environ.get("KORIN_BIN", ROOT / "core/target/debug/korin"))
        if not KORIN.is_file():
            subprocess.run(["cargo", "build", "-p", "korin-cli", "--locked"], cwd=ROOT / "core", check=True)
    return KORIN


def hashes(*spans):
    """The made-up SHA-256 of the numbers of each (first, last + 1) span, one per line."""
    return "".join(hashlib.sha256(b"%d" % i).hexdigest() + "\n" for a, b in spans for i in range(a, b))


def names(prefix, n):
    return "".join("%s%d.test\n" % (prefix, i) for i in range(n))


class Channel:
    """The lists channel, one day after another: what a day publishes is what the next one compares with."""

    def __init__(self, root):
        self.root = Path(root)
        self.sources, self.day, self.published = [], 0, None
        self.counts = self.root / "source-counts.json"
        self.clean = True  # whether a danger list has none of the day's reference names
        (self.root / "downloads").mkdir()
        (self.root / "own").mkdir()
        for name, text in FILES.items():
            (self.root / name).write_text(text, encoding="utf-8")
        self.source("psl", "psl", "psl", PSL, url="https://publicsuffix.org/list/public_suffix_list.dat")
        self.source("pesca", "phishing", "domains", names("estafa", 20))

    def source(self, sid, kind, fmt, text, **fields):
        s = {"id": sid, "kind": kind, "format": fmt, "url": "https://listas.example/%s" % sid, "archive": None,
             "auth": None, "max_bytes": 1 << 20, "name": "Fuente " + sid, "license": "MIT",
             "legal": "docs/legal/fuentes-de-datos.md#" + sid}
        if kind in ("phishing", "malware"):
            s.update(confidence="confirmed", copies=[], c02b_basis={
                "via": "channel", "date": "2026-01-01", "ref": "x", "definition_sha256": "0" * 64, "measured": "x"})
        self.sources = [o for o in self.sources if o["id"] != sid] + [dict(s, **fields)]
        self.download(sid, text)

    def download(self, sid, text):
        (self.root / "downloads" / sid).write_text(text, encoding="utf-8")

    def build(self, *holds):
        """One day's `korin lists build`, as lists.yml calls it; returns the process."""
        self.day += 1
        self.holds = holds
        r, self.out = self.root, self.root / ("day%d" % self.day)
        (r / "sources.json").write_text(json.dumps({"version": 1, "sources": self.sources}), encoding="utf-8")
        args = [str(korin()), "lists", "build", "--sources", r / "sources.json", "--downloads", r / "downloads",
                "--own", r / "own", "--never-block", r / "never-block.txt",
                "--restricted", ROOT / "data/sufijos-restringidos.txt", "--false-positives", r / "falsos-positivos.txt",
                "--exact-user-content", r / "exactos.txt", "--brands", r / "marcas.json",
                "--tenancy", r / "multiusuario.txt", "--ads-trackers-exceptions", r / "excepciones.txt",
                "--popularity-pending", "--fp-report", r / "fp.tsv", "--hashes-allow", r / "hashes-allow.txt", "--public-test-certificates", r / "certificados.txt",
                "--out", self.out,
                "--generated-at", "2026-01-%02dT04:00:00Z" % self.day]
        for h in holds:
            args += ["--hold", h]
        if self.published:
            p = self.published
            args += ["--previous", p / "manifest.json", "--previous-dir", p, "--previous-sources", r / "sources.txt"]
            if self.counts.exists():  # lists.yml goes on without it when it cannot be downloaded.
                args += ["--previous-counts", self.counts]
        self.res = subprocess.run([str(a) for a in args], capture_output=True, text=True)
        return self.res

    def publish(self):
        """What lists.yml keeps of the build for the next day, with the scripts that keep it."""
        r, out, was = self.root, self.out, self.published
        digest = hashlib.sha256("".join((r / f).read_text(encoding="utf-8") for f in [*FILES, "sources.json"]).encode())
        report = cl.apply(out, self.res.stdout, cl.Before(was) if was else None, self.sources,
                          cl.read_holds("\n".join(self.holds)), digest.hexdigest(),
                          {s["id"] for s in self.sources if s["kind"] in pl.DANGER_KINDS},
                          lambda name: (was / name).read_bytes() if (was / name).is_file() else None,
                          lambda kind, data: self.clean)
        bad = cl.problems(self.manifest(), json.loads((was / "manifest.json").read_bytes()) if was else None, report)
        assert not bad, bad
        (r / "build.out").write_text(report, encoding="utf-8")
        for args in (["stamp", "--report", r / "build.out", "--manifest", out / "manifest.json", "--out",
                      out / "build.out"],
                     ["sources", "--build-out", out / "build.out", "--manifest", out / "manifest.json", "--out",
                      r / "sources.txt"]):
            subprocess.run([sys.executable, "-I", str(PLAN)] + [str(a) for a in args], check=True)
        dated = [s for s in self.sources if s["kind"] in pl.DANGER_KINDS]
        (out / pl.UPSTREAM).write_text(json.dumps({
            "version": 1, "upstream_changed_at": {s["id"]: "2026-01-01" for s in dated},
            "url": {s["id"]: s["url"] for s in dated}}), encoding="utf-8")
        counts = pl.load_source_counts(out, self.manifest(), (out / "build.out").read_bytes())
        self.counts.write_bytes(counts)
        self.published = out

    def manifest(self):
        return json.loads((self.out / "manifest.json").read_bytes())

    def entries(self, kind):
        for line in self.res.stdout.splitlines():
            if line.startswith(kind + " entries="):
                return int(line.split()[1][len("entries="):])
        return None


class Days(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ch = Channel(tmp.name)

    def ok(self, *holds):
        """A day that publishes: phishing is always out. Returns its manifest."""
        res = self.ch.build(*holds)
        self.assertEqual(res.returncode, 0, "day %d: %s" % (self.ch.day, res.stderr))
        self.ch.publish()
        m = self.ch.manifest()
        self.assertIn("phishing", [l["kind"] for l in m["lists"]])
        return m

    def refused(self, *holds):
        """A day whose build ends with 2 and writes nothing; returns the message."""
        res = self.ch.build(*holds)
        self.assertEqual(res.returncode, 2, "day %d: %s" % (self.ch.day, res.stdout + res.stderr))
        self.assertFalse(self.ch.out.exists())
        return res.stderr

    def stays_out(self, sid, reason, why, *holds):
        """A day `sid` was not fit to come back: its list is the one of the day before, marked, and the build says it as of
        any held source. The reason and `why` are only in the local report."""
        before = next((l for l in json.loads((self.ch.published / "manifest.json").read_bytes())["lists"]
                       if l["kind"] == "hashes"), None)
        m = self.ok(*holds)
        self.assertEqual(next((l for l in m["lists"] if l["kind"] == "hashes"), None), before)
        self.assertEqual(m.get("withheld" if before is None else "incomplete"), ["hashes"])
        self.assertIn("held %s\n" % sid, self.ch.res.stdout)
        for public in (reason, why):
            self.assertNotIn(public, self.ch.res.stdout + self.ch.res.stderr)
        report = (self.ch.root / "fp.tsv").read_text(encoding="utf-8")
        self.assertIn("\n%s\t%s\n" % (sid, reason), report)
        self.assertIn(why, report)

    def two_sources(self, **small):
        """«grande» with 60 hashes of its own and «chica» with 40."""
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)), min_entries=30)
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)), **dict({"min_entries": 10}, **small))
        self.ok()
        self.assertEqual(self.ch.entries("hashes"), 100)

    def kept(self):
        """The `whole` lines that the day's publication hands to the next one."""
        out = {}
        for line in (self.ch.root / "sources.txt").read_text(encoding="utf-8").splitlines():
            if line.startswith("whole "):
                kind, entries, *only = line.split(" ")[1:]
                out[kind] = {"entries": int(entries[len("entries="):])}
                if only and only[0].startswith("from="):
                    out[kind]["from"] = only[0][len("from="):].split(",")
                elif only:
                    pairs = (p.split(":") for p in only[0][len("only="):].split(","))
                    out[kind]["only"] = {sid: int(n) for sid, n in pairs}
        return out


class HeldSource(Days):
    def test_held_for_permission_over_its_own_floor_publishes_every_day(self):
        self.two_sources()
        for reason in ("licence", "licence", "gone"):
            m = self.ok("grande:" + reason)
            self.assertEqual(self.ch.entries("hashes"), 40)
            self.assertNotIn("withheld", m)
            named = next(l["sources"] for l in m["lists"] if l["kind"] == "hashes")
            self.assertEqual([s["name"] for s in named], ["Fuente chica"])

    def test_held_for_permission_under_its_own_floor_is_withheld_every_day(self):
        self.two_sources(min_entries=11)  # Floor 30 + 11 = 41, over the 40 that are left.
        for _ in range(3):
            m = self.ok("grande:licence")
            self.assertEqual(m["withheld"], ["hashes"])
            self.assertIn("kind_withheld hashes held=grande entries=40 floor=41\n", self.ch.res.stdout)

    def test_withheld_since_its_first_day_it_stays_withheld(self):
        # No whole day says which sources the kind had: the floor of all of them counts.
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)), min_entries=30)
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)), min_entries=11)
        for _ in range(3):
            self.assertEqual(self.ok("grande:licence")["withheld"], ["hashes"])

    def test_held_for_permission_with_nothing_left_is_withheld(self):
        # The only hash left is on the allow-list: nothing to publish, and the other lists go out all the same.
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        self.ch.source("chica", "hashes", "hashes", hashes((60, 61)))
        self.ok()
        (self.ch.root / "hashes-allow.txt").write_text(hashes((60, 61)), encoding="utf-8")
        for _ in range(3):
            self.assertEqual(self.ok("grande:licence")["withheld"], ["hashes"])

    def test_an_empty_list_with_no_held_source_still_fails(self):
        self.ch.source("chica", "hashes", "hashes", hashes((60, 61)))
        (self.ch.root / "hashes-allow.txt").write_text(hashes((60, 61)), encoding="utf-8")
        self.assertIn("list hashes is empty", self.refused())

    def test_a_kind_that_is_no_danger_does_not_stop_the_others_either(self):
        self.ch.source("mucho", "ads", "domains", names("anuncio", 70))
        self.ch.source("poco", "ads", "domains", names("rotulo", 30))
        self.ok()
        for _ in range(3):
            self.ok("mucho:unverified")
            self.assertEqual(self.ch.entries("ads"), 30)

    def test_a_source_present_is_still_compared_with_itself(self):
        self.two_sources()
        self.ok("grande:licence")
        self.ch.download("chica", hashes((60, 79)))
        self.assertIn("source chica shrank from 40 to 19", self.refused("grande:licence"))
        self.ch.download("chica", hashes((60, 90)))
        self.ok("grande:licence")

    def test_held_on_suspicion_under_half_of_the_last_whole_list_fails_on_any_day(self):
        self.two_sources()
        self.assertIn("suspicious_hold_guts_kind hashes: without its held sources the kind has 40 entries, under "
                      "its floor 50", self.refused("grande:exclude_unreadable"))
        # With one that was in yesterday's list it is the last whole day that counts, not yesterday's 60.
        self.ch.source("otra", "hashes", "hashes", hashes((100, 105)))
        self.ok("chica:exclude_unreadable")
        self.ch.download("grande", hashes((0, 45)))
        self.assertIn("suspicious_hold_guts_kind hashes: without its held sources the kind has 45 entries, under "
                      "its floor 50", self.refused("chica:exclude_unreadable", "otra:exclude_unreadable"))
        # With another URL it was in that list all the same.
        self.ch.source("otra", "hashes", "hashes", hashes((100, 105)), url="https://otra.example/otra")
        self.assertIn("suspicious_hold_guts_kind hashes",
                      self.refused("chica:exclude_unreadable", "otra:exclude_unreadable"))

    def test_held_on_suspicion_the_size_is_compared_too(self):
        # Without a last whole day to compare with, the size of yesterday's list is the only ratio there is.
        self.two_sources(min_entries=5)
        path = self.ch.root / "sources.txt"
        path.write_text("".join(l for l in path.read_text(encoding="utf-8").splitlines(True)
                                if not l.startswith("whole ")), encoding="utf-8")
        self.assertIn("list hashes shrank from", self.refused("grande:exclude_unreadable"))
        self.ok("grande:licence")

    def test_a_source_that_was_out_yesterday_and_is_suspected_today_is_as_held_for_permission(self):
        self.two_sources()
        before = self.ok("grande:licence")
        for hold in ("grande:exclude_unreadable", "grande:exclude_unreadable", "grande:licence"):
            m = self.ok(hold)
            self.assertEqual((m["lists"], m["incomplete"]), (before["lists"], ["hashes"]))
        # Back in the list, and suspected the next day: half of the last whole day counts again.
        self.ok()
        self.assertIn("suspicious_hold_guts_kind hashes", self.refused("grande:exclude_unreadable"))

    def test_the_alarms_of_the_build_on_a_source_that_was_out_yesterday(self):
        self.ch.source("fija", "ads", "domains", names("rotulo", 30))
        self.ch.source("subida", "ads", "domains", names("anuncio", 70),
                       growth_alarm={"group": "subida", "max_entries": 100, "max_growth": 0.5})
        self.ok()
        self.ok("subida:licence")
        self.ch.download("subida", names("anuncio", 300))
        self.ok()
        self.assertEqual(self.ch.entries("ads"), 30)

    def test_a_source_seen_for_the_first_time_and_suspected_does_not_stop_the_others(self):
        self.ch.source("fija", "ads", "domains", names("rotulo", 30))
        self.ok()
        self.ch.source("nueva", "malware", "domains", names("malo", 300),
                       growth_alarm={"group": "nueva", "max_entries": 100, "max_growth": 0.5})
        for _ in range(2):
            self.assertEqual(self.ok()["withheld"], ["malware"])

    def test_a_new_source_that_cannot_be_used_stops_everything(self):
        # A mistake of ours in a reviewed file: nobody would see it as one more held source.
        self.two_sources()
        for kind, text, fields, why in (
                ("hashes", "", {}, "has no valid entries"), ("ads", "", {}, "has no valid entries"),
                ("hashes", hashes((200, 210)), {"min_entries": 11}, "below its min_entries 11"),
                ("hashes", hashes((200, 210)) + "<p>\n" * 11, {}, "of 21 lines skipped"),
                ("hashes", "otra\n%s" % hashes((200, 201)), {"format": "hashes-csv", "column": "sha256"}, "column")):
            with self.subTest(why=why, kind=kind):
                self.ch.source("nueva", kind, "hashes" if kind == "hashes" else "domains", text, **fields)
                self.assertIn(why, self.refused())
                self.assertIn("source nueva", self.ch.res.stderr)

    def test_a_new_source_suspected_takes_nothing_from_the_list_and_is_never_missed(self):
        self.ch.source("fija", "malware", "domains", names("malo", 30))
        self.ch.source("vecinal", "phishing", "domains", names("comun", 20), confidence="community")
        self.ch.source("firme", "phishing", "domains", names("comun", 20))
        self.ok()
        kept = self.kept()
        # Its min_entries is over all there is: that is not a floor for a list that never had it.
        self.ch.source("nueva", "malware", "domains", names("peor", 300), min_entries=50,
                       growth_alarm={"group": "nueva", "max_entries": 100, "max_growth": 0.5})
        for _ in range(3):
            m = self.ok()
            self.assertIn("held nueva\n", self.ch.res.stdout)
            self.assertEqual((m.get("withheld"), m.get("incomplete")), (None, None))
            self.assertEqual(self.ch.entries("malware"), 30)
            self.assertEqual(self.kept(), kept)
        # Out since its first day, it is no longer a mistake of today: unfit, it stays out.
        self.ch.download("nueva", "")
        self.assertNotIn("incomplete", self.ok())
        # The others are still compared and still missed.
        self.assertEqual(self.ok("firme:licence")["incomplete"], ["phishing"])
        self.ok()
        self.ch.download("fija", names("malo", 14))
        self.assertIn("source fija shrank from 30 to 14", self.refused())
        self.ch.download("fija", names("malo", 40))
        self.ok()
        self.assertEqual(self.kept()["malware"], {"entries": 40, "only": {"fija": 40}})
        # It is fit at last, and from then on it counts.
        self.ch.download("nueva", names("peor", 60))
        self.ok()
        self.assertEqual(self.kept()["malware"]["entries"], 100)
        self.assertEqual(self.ok("nueva:licence")["withheld"], ["malware"])  # 40 under the floor of 51.

    def test_a_new_source_suspected_while_another_one_is_held(self):
        self.ch.source("grande", "malware", "domains", names("malo", 95))
        self.ch.source("chica", "malware", "domains", names("peor", 5))
        self.ok()
        self.ch.source("nueva", "malware", "domains", names("otro", 300), min_entries=200,
                       growth_alarm={"group": "nueva", "max_entries": 100, "max_growth": 0.5})
        for _ in range(2):
            m = self.ok("chica:licence")
            self.assertEqual((m.get("withheld"), m.get("incomplete")), (None, None))
            self.assertEqual(self.ch.entries("malware"), 95)

    def test_a_source_held_in_a_build_with_nothing_before_is_missed(self):
        # That build cannot tell a new source from one that was published: it is never taken for new later.
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)))
        for _ in range(3):
            self.assertEqual(self.ok("grande:licence")["incomplete"], ["hashes"])
        self.assertNotIn("incomplete", self.ok())

    def test_a_source_moved_to_a_kind_of_its_own_and_unfit_stays_out(self):
        self.ch.source("fija", "ads", "domains", names("rotulo", 60))
        self.ch.source("movida", "ads", "domains", names("anuncio", 20))
        self.ok()
        self.ch.source("movida", "trackers", "domains", "")
        self.assertEqual(self.ok()["withheld"], ["trackers"])
        self.assertEqual(self.ch.entries("ads"), 60)

    def test_the_total_of_the_last_whole_day_is_kept_while_a_source_is_held(self):
        self.two_sources()
        self.assertEqual(self.kept()["hashes"]["entries"], 100)
        self.ch.download("pesca", names("estafa", 24))
        for _ in range(3):
            self.ok("grande:licence")
            self.assertEqual([self.kept()[k]["entries"] for k in ("hashes", "phishing")], [100, 24])
        self.ch.download("grande", hashes((0, 59)))
        self.ok()
        self.assertEqual(self.kept()["hashes"]["entries"], 99)


SPY_APPS = ["App %d" % i for i in range(100)]


def spy_csv(n):
    """`n` rows of made-up apps, each with its own file, package and certificate, and one that is taken out."""
    rows = ["SHA256,Package Name,Certificate,Version,App"]
    for i in range(n):
        rows.append("%s,com.example.app%d,%s,1,App %d" % (
            hashlib.sha256(b"spy%d" % i).hexdigest(), i, hashlib.sha1(b"cert%d" % i).hexdigest().upper(), i))
    rows.append("%s,com.example.familia,%s,1,Familia" % ("f" * 64, "a" * 40))
    return "\n".join(rows) + "\n"


class Apart(Days):
    """A list that stands apart: withheld alone, on as many days as its source is out."""

    def spy(self, n=20, **fields):
        self.ch.source("espia", "stalkerware", "hashes-csv", spy_csv(n), **dict({
            "column": "SHA256", "pair_columns": {"package": "Package Name", "certificate": "Certificate"},
            "exclude_apps": {"column": "App", "names_from": "https://listas.example/nombres",
                             "names_also": [hashlib.sha256(b"Familia").hexdigest()],
                             "min_names": 1, "min_packages": 1},
            "reviewed_names": sorted(hashlib.sha256(a.encode()).hexdigest() for a in SPY_APPS),
            "growth_alarm": {"group": "espia", "max_entries": 1000, "max_growth": 0.5}}, **fields))
        self.ch.download("espia.apps", "Otra\n")
        self.ch.download("espia.packages", "com.example.otra\n")

    def others(self, m):
        return {l["kind"]: l["sha256"] for l in m["lists"] if l["kind"] != "stalkerware"}

    def test_second_and_third_day_held_publish_the_rest(self):
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        self.spy()
        first = self.ok()
        self.assertEqual(self.ch.entries("stalkerware"), 40)
        self.assertIn("stalkerware files=20 pairs=20 excluded_certificates=0\n", self.ch.res.stdout)
        kept = self.kept()["stalkerware"]
        self.assertEqual(kept, {"entries": 40, "from": ["espia"]})
        held = lambda: self.ok("espia:exclude_unreadable")  # noqa: E731
        short = lambda: (self.ch.download("espia", spy_csv(3)), self.ok())[1]  # noqa: E731
        more = lambda: (self.ch.download("espia", spy_csv(90)), self.ok())[1]  # noqa: E731
        empty = lambda: (self.ch.download("espia", ""), self.ok())[1]  # noqa: E731
        for day in (held, held, short, short, more, more, empty, empty, held):
            m = day()
            self.assertEqual((m["withheld"], m.get("incomplete")), (["stalkerware"], None))
            self.assertEqual(self.others(m), self.others(first))
            self.assertEqual(self.kept()["stalkerware"], kept)
            self.assertIn("held-baseline espia entries=40\n", self.ch.res.stdout)
        # It comes back by itself, and whole.
        self.ch.download("espia", spy_csv(21))
        self.assertNotIn("withheld", self.ok())
        self.assertEqual(self.kept()["stalkerware"]["entries"], 42)

    def test_unfit_since_its_first_day_it_is_withheld_and_nothing_else(self):
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        first = self.ok()
        self.spy()
        self.ch.download("espia", "<html>\n")
        for _ in range(3):
            m = self.ok()
            self.assertEqual(m["withheld"], ["stalkerware"])
            self.assertEqual(self.others(m), self.others(first))
        self.ch.download("espia", spy_csv(20))
        self.assertNotIn("withheld", self.ok())


class DeadAddress(Days):
    """The fetch and the build of each day, with addresses that do not answer."""

    def setUp(self):
        super().setUp()
        self.dead = set()
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)))

    def upstream(self, source, opener, dest, *args):
        """What _download does, from what the channel's sources gave."""
        if source.id in self.dead:
            raise fs.FetchError("network error (URLError) after 3 attempts")
        Path(dest).write_text(self.ch.given[source.id], encoding="utf-8")

    def today(self, day):
        """The fetch of the day, and the build if there is one. Returns whether something was published."""
        r = self.ch.root
        if self.ch.day == 0:
            self.ch.given = {p.name: p.read_text(encoding="utf-8") for p in (r / "downloads").iterdir()}
        self.ch.day = day - 1
        for p in (r / "downloads").iterdir():
            p.unlink()
        (r / "sources.json").write_text(json.dumps({"version": 1, "sources": self.ch.sources}), encoding="utf-8")
        argv = ["--sources", r / "sources.json", "--out", r / "downloads", "--holds-out", r / "holds.txt"]
        if self.ch.published:
            argv += ["--previous-manifest", self.ch.published / "manifest.json", "--previous-sources", r / "sources.txt"]
        now = datetime.datetime(2026, 1, day, 4, tzinfo=datetime.timezone.utc)
        self.log = io.StringIO()
        with mock.patch.object(fs, "_download", self.upstream), contextlib.redirect_stdout(self.log), \
                contextlib.redirect_stderr(self.log):
            if fs.main([str(a) for a in argv], now=now) != 0:
                return False
        self.m = self.ok(*(r / "holds.txt").read_text(encoding="utf-8").split())
        return True

    def test_one_dead_address_from_the_first_day_to_its_return(self):
        self.assertTrue(self.today(1))
        self.assertEqual(self.ch.entries("hashes"), 100)
        self.dead = {"grande"}
        self.assertFalse(self.today(2))
        self.assertFalse(self.today(3))
        # Three days with the same lists: the others go on, without it and saying so.
        self.assertTrue(self.today(4))
        self.assertEqual((self.ch.entries("hashes"), self.m["incomplete"]), (40, ["hashes"]))
        self.assertIn("held grande\nheld-baseline grande entries=60\n", self.ch.res.stdout)
        # Already out, it no longer stops anything.
        self.assertTrue(self.today(5))
        self.assertEqual(self.m["incomplete"], ["hashes"])
        # Another one that was in the list does, from its first day.
        self.dead = {"grande", "pesca"}
        self.assertFalse(self.today(6))
        # Short, it is not back.
        self.dead, whole = set(), self.ch.given["grande"]
        self.ch.given["grande"] = hashes((0, 20))
        self.assertTrue(self.today(7))
        self.assertEqual((self.ch.entries("hashes"), self.m["incomplete"]), (40, ["hashes"]))
        self.ch.given["grande"] = whole
        self.assertTrue(self.today(8))
        self.assertEqual((self.ch.entries("hashes"), self.m.get("incomplete")), (100, None))
        self.dead = {"grande"}
        self.assertFalse(self.today(9))

    def test_a_day_without_network_never_publishes(self):
        self.assertTrue(self.today(1))
        self.dead = {s["id"] for s in self.ch.sources}
        for day in range(2, 10):
            self.assertFalse(self.today(day))
        # Nor one in which only the list of public suffixes fails.
        self.dead = {"psl"}
        self.assertFalse(self.today(10))
        self.dead = set()
        self.assertTrue(self.today(11))
        self.assertEqual(self.ch.entries("hashes"), 100)


class KeptList(DeadAddress):
    """With the switch on: the kind of a source that is down keeps the list people have, with its date."""

    def setUp(self):
        super().setUp()
        on = mock.patch.object(cl, "WRITE_CARRIED", True)
        on.start()
        self.addCleanup(on.stop)
        self.ch.source("anuncios", "ads", "domains", names("anuncio", 30))
        self.ch.source("otros-anuncios", "ads", "domains", names("otro", 30))

    # The days of the class above are those of the switch off.
    test_one_dead_address_from_the_first_day_to_its_return = None

    def entry(self, kind, m=None):
        return next((l for l in (m or self.m)["lists"] if l["kind"] == kind), None)

    def date(self, day):
        return "2026-01-%02dT04:00:00Z" % day

    def test_the_others_go_out_and_this_one_keeps_its_date_for_seven_days(self):
        self.assertTrue(self.today(1))
        whole, first = self.entry("ads"), self.m
        self.dead = {"anuncios"}
        for day in range(2, 9):
            # Another list of every day, to see that they are not the old ones.
            self.ch.given["pesca"] = names("estafa", 20 + day)
            self.assertTrue(self.today(day), self.log.getvalue())
            self.assertEqual(self.m["generated_at"], self.date(day))
            self.assertEqual(self.m["carried"], [{"kind": "ads", "generated_at": self.date(1)}], day)
            self.assertEqual(self.entry("ads"), whole)
            self.assertEqual((self.ch.out / whole["file"]).read_bytes(),
                             (self.ch.root / "day1" / whole["file"]).read_bytes())
            self.assertNotEqual(self.entry("phishing"), self.entry("phishing", first))
            self.assertNotIn("withheld", self.m)
            self.assertNotIn("incomplete", self.m)
            check = subprocess.run([str(korin()), "manifest", "check", str(self.ch.out / "manifest.json"),
                                    "--max-future-hours", "48"], capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, check.stderr)
        # The eighth day after: what is held is held as always, and nothing old is left.
        self.assertTrue(self.today(9))
        self.assertNotIn("carried", self.m)
        self.assertEqual(self.ch.entries("ads"), 30)
        self.assertNotEqual(self.entry("ads"), whole)

    def test_back_it_is_of_today(self):
        self.assertTrue(self.today(1))
        self.dead = {"anuncios"}
        self.assertTrue(self.today(2))
        self.dead = set()
        self.ch.given["anuncios"] = names("anuncio", 31)
        self.assertTrue(self.today(3))
        self.assertNotIn("carried", self.m)
        self.assertEqual(self.ch.entries("ads"), 61)
        # And one that comes back short, when people have it whole, is not taken as if it had been out.
        self.dead = {"anuncios"}
        self.assertTrue(self.today(4))
        self.assertEqual(self.m["carried"], [{"kind": "ads", "generated_at": self.date(3)}])
        self.dead, self.ch.given["anuncios"] = set(), names("anuncio", 3)
        with self.assertRaises(AssertionError) as e:
            self.today(5)
        self.assertIn("anuncios", str(e.exception))

    def test_a_list_with_its_only_source_down_is_kept_too(self):
        self.assertTrue(self.today(1))
        self.dead = {"pesca", "grande"}
        self.assertTrue(self.today(2), self.log.getvalue())
        self.assertEqual([c["kind"] for c in self.m["carried"]], ["phishing", "hashes"])
        self.assertEqual([l["kind"] for l in self.m["lists"]], ["ads", "phishing", "hashes", "psl"])

    def withheld_after(self, change, *dead, kind="ads"):
        self.assertTrue(self.today(1))
        self.dead = set(dead or ["anuncios"])
        self.assertTrue(self.today(2))
        self.assertIn(kind, [c["kind"] for c in self.m["carried"]])
        name = self.entry(kind)["file"]
        change()
        if kind == "phishing":  # the day of the class above asks for it
            self.ok = lambda *holds: (self.ch.build(*holds), self.ch.publish(), self.ch.manifest())[2]
        self.assertTrue(self.today(3))
        self.assertNotIn(kind, [c["kind"] for c in self.m.get("carried", [])])
        self.assertIn(kind, self.m["withheld"])
        self.assertIsNone(self.entry(kind))
        self.assertFalse((self.ch.out / name).exists())
        self.assertEqual(self.ch.res.returncode, 0)

    def test_a_change_in_the_own_data_withholds_it(self):
        for file, text in (("never-block.txt", "protegido.test\nanuncio3.test\n"), ("excepciones.txt", "# otra\n"),
                           ("hashes-allow.txt", "%s\n" % ("0" * 64))):
            with self.subTest(file):
                self.setUp()
                self.withheld_after(lambda: (self.ch.root / file).write_text(text, encoding="utf-8"))

    def test_a_change_of_licence_withholds_it(self):
        self.withheld_after(lambda: self.ch.source("anuncios", "ads", "domains", "", license="Apache-2.0"))

    def test_another_source_of_the_list_held_for_something_else_withholds_it(self):
        self.assertTrue(self.today(1))
        self.dead = {"anuncios"}
        build = self.ch.build
        self.ch.build = lambda *holds: build(*holds, "otros-anuncios:licence")
        self.assertTrue(self.today(2))
        self.assertEqual((self.m["withheld"], self.m.get("carried")), (["ads"], None))

    def test_a_danger_list_with_a_name_of_today_s_references_is_withheld(self):
        self.withheld_after(lambda: setattr(self.ch, "clean", False), "pesca", kind="phishing")

    def test_what_all_the_others_need_still_stops_everything(self):
        self.assertTrue(self.today(1))
        for sid in ("psl",):
            self.dead = {sid}
            self.assertFalse(self.today(2))
        self.ch.source("resta", "exclude", "domains", names("nada", 3))
        self.ch.source("anuncios", "ads", "domains", names("anuncio", 30), exclude=["resta"])
        self.ch.given["resta"] = names("nada", 3)
        self.dead = {"resta"}
        self.assertFalse(self.today(2))

    def test_nor_is_a_list_kept_whose_source_another_one_subtracts(self):
        self.ch.source("rastreo", "trackers", "domains", names("rastro", 30), exclude=["anuncios"])
        self.assertTrue(self.today(1))
        self.dead = {"anuncios"}
        self.assertFalse(self.today(2))

    def test_the_second_run_of_a_day_builds_what_was_kept(self):
        self.assertTrue(self.today(1))
        self.dead = {"anuncios"}
        self.assertTrue(self.today(2))
        self.assertFalse(cl.is_whole_today(self.m, (self.ch.out / "build.out").read_text(), datetime.datetime(
            2026, 1, 2, 16, tzinfo=datetime.timezone.utc)))
        self.dead = set()
        self.assertTrue(self.today(3))
        report = (self.ch.out / "build.out").read_text()
        for hour, day, whole in ((16, 3, True), (4, 4, False)):
            now = datetime.datetime(2026, 1, day, hour, tzinfo=datetime.timezone.utc)
            self.assertEqual(cl.is_whole_today(self.m, report, now), whole)


class Ranges(Days):
    """Sources with the entries of a range of numbers."""

    FORMATS = {"hashes": "hashes", "malware": "domains", "ads": "domains"}

    def put(self, kind, sid, a, b, **fields):
        """The source `sid` of `kind` with the entries of the numbers from a to b."""
        text = hashes((a, b)) if kind == "hashes" else "".join("n%d.test\n" % i for i in range(a, b))
        self.ch.source(sid, kind, self.FORMATS.get(kind, "domains"), text, **fields)

    def take_out(self, sid):
        self.ch.sources = [s for s in self.ch.sources if s["id"] != sid]

    def start(self, kind, gone=45, rest=55):
        """A first day with «vieja» and «fija»."""
        self.ch.published = None
        self.ch.sources = [s for s in self.ch.sources if s["kind"] in ("psl", "phishing")]
        self.put(kind, "vieja", 0, gone)
        self.put(kind, "fija", gone, gone + rest)
        self.ok()


class Replaced(Ranges):
    """A source is taken out and the one that stands in its place is held: the last whole day is still the measure."""

    def test_the_list_is_marked_while_the_new_source_is_held(self):
        alarm = {"growth_alarm": {"group": "nueva", "max_entries": 30, "max_growth": 0.5}}
        for kind in ("hashes", "malware"):
            for holds, fields in ((("nueva:licence",), {}), (("nueva:exclude_unreadable",), {}), ((), alarm)):
                if kind == "hashes" and fields:
                    continue  # That alarm is not for this kind.
                with self.subTest(kind=kind, holds=holds):
                    self.start(kind)
                    kept = self.kept()[kind]
                    self.take_out("vieja")
                    self.put(kind, "nueva", 0, 45, min_entries=40, **fields)
                    for _ in range(3):
                        m = self.ok(*holds)
                        self.assertEqual((m.get("incomplete"), m.get("withheld")), ([kind], None))
                        self.assertIn("held nueva\n", self.ch.res.stdout)
                        self.assertEqual((self.ch.entries(kind), self.kept()[kind]), (55, kept))
                    self.put(kind, "nueva", 0, 45, min_entries=40)
                    self.assertNotIn("incomplete", self.ok())
                    self.assertEqual(self.kept()[kind], {"entries": 100, "only": {"fija": 55, "nueva": 45}})

    def test_the_last_whole_day_is_kept_in_the_kinds_that_are_not_marked_too(self):
        self.start("ads")
        kept = self.kept()["ads"]
        self.assertEqual(kept, {"entries": 100, "from": ["fija", "vieja"]})
        self.take_out("vieja")
        self.put("ads", "nueva", 0, 45)
        for _ in range(3):
            self.assertNotIn("incomplete", self.ok("nueva:licence"))
            self.assertEqual(self.kept()["ads"], kept)
        # Half of that day counts when one that was in the list is suspected.
        self.put("ads", "otra", 200, 210)
        self.ok("nueva:licence")
        self.put("ads", "fija", 45, 85)
        self.ok("nueva:licence")
        self.assertIn("suspicious_hold_guts_kind ads: without its held sources the kind has 40 entries, under its "
                      "floor 50", self.refused("nueva:licence", "otra:exclude_unreadable"))

    def test_a_held_source_with_another_id_is_still_missed(self):
        self.start("hashes", 60, 40)
        self.assertEqual(self.ok("vieja:licence")["incomplete"], ["hashes"])
        self.take_out("vieja")
        self.put("hashes", "vieja-2", 0, 60, url="https://listas.example/vieja")
        for _ in range(3):
            self.assertEqual(self.ok("vieja-2:licence")["incomplete"], ["hashes"])
            self.assertEqual(self.kept()["hashes"]["entries"], 100)
        # And changed for another one that is held as well.
        self.take_out("vieja-2")
        self.put("hashes", "vieja-3", 0, 60)
        self.assertEqual(self.ok("vieja-3:licence")["incomplete"], ["hashes"])

    def test_a_held_source_with_another_id_and_no_whole_day_behind(self):
        self.put("hashes", "vieja", 0, 60)
        self.put("hashes", "fija", 60, 100)
        self.assertEqual(self.ok("vieja:licence")["incomplete"], ["hashes"])
        self.take_out("vieja")
        self.put("hashes", "vieja-2", 0, 60)
        for _ in range(2):
            self.assertEqual(self.ok("vieja-2:licence")["incomplete"], ["hashes"])
            self.assertNotIn("hashes", self.kept())

    def test_taken_out_later_than_the_new_one_came(self):
        self.start("hashes")
        self.put("hashes", "nueva", 0, 45)
        self.assertNotIn("incomplete", self.ok("nueva:licence"))
        self.take_out("vieja")
        self.assertEqual(self.ok("nueva:licence")["incomplete"], ["hashes"])

    def test_moved_to_another_kind_it_is_gone_from_its_own(self):
        self.start("malware")
        self.put("ads", "vieja", 0, 45)
        self.put("malware", "nueva", 0, 45)
        for _ in range(2):
            self.assertEqual(self.ok("nueva:licence")["incomplete"], ["malware"])
            self.assertEqual(self.kept()["malware"]["entries"], 100)

    def test_back_and_suspected_it_stops_nothing(self):
        self.start("hashes")
        self.take_out("vieja")
        self.put("hashes", "nueva", 0, 45)
        self.ok("nueva:licence")
        self.take_out("nueva")
        self.put("hashes", "vieja", 0, 45)
        self.put("hashes", "fija", 45, 93)  # Under half of the last whole day.
        self.assertEqual(self.ok("vieja:exclude_unreadable")["incomplete"], ["hashes"])

    def test_the_source_taken_out_is_back_and_held(self):
        self.start("hashes")
        self.take_out("vieja")
        self.put("hashes", "nueva", 0, 45)
        self.ok("nueva:licence")
        self.take_out("nueva")
        self.put("hashes", "vieja", 0, 45)
        for hold in ("vieja:exclude_unreadable", "vieja:licence"):
            self.assertEqual(self.ok(hold)["incomplete"], ["hashes"])
            self.assertEqual(self.kept()["hashes"]["entries"], 100)
        self.assertNotIn("incomplete", self.ok())

    def test_a_small_one_is_not_marked_but_the_day_is_kept(self):
        self.start("hashes", 10, 90)
        self.take_out("vieja")
        self.put("hashes", "nueva", 0, 10)
        for _ in range(2):
            self.assertNotIn("incomplete", self.ok("nueva:licence"))
            self.assertEqual(self.kept()["hashes"]["entries"], 100)
        self.put("hashes", "fija", 10, 99)
        self.assertEqual(self.ok("nueva:licence")["incomplete"], ["hashes"])

    def test_the_growth_of_another_source_does_not_make_up_for_it(self):
        self.start("hashes")
        self.take_out("vieja")
        self.put("hashes", "nueva", 0, 45)
        self.put("hashes", "fija", 45, 145)
        self.assertEqual(self.ok("nueva:licence")["incomplete"], ["hashes"])
        self.assertEqual(self.ch.entries("hashes"), 100)

    def test_one_that_is_published_in_its_place_makes_up_for_it(self):
        self.start("hashes")
        self.take_out("vieja")
        self.put("hashes", "relevo", 0, 45)
        self.put("hashes", "nueva", 200, 300)
        self.assertNotIn("incomplete", self.ok("nueva:licence"))
        self.assertEqual(self.ch.entries("hashes"), 100)

    def test_what_makes_up_for_it_is_only_what_nobody_else_gives(self):
        # «relevo» gives what «fija» gave already, and «fija» grows as much as is missing.
        self.start("hashes")
        self.take_out("vieja")
        self.put("hashes", "nueva", 0, 45)
        self.put("hashes", "relevo", 45, 100)
        self.put("hashes", "fija", 45, 145)
        for _ in range(3):
            self.assertEqual(self.ok("nueva:licence")["incomplete"], ["hashes"])
            self.assertEqual(self.ch.entries("hashes"), 100)

    def test_one_held_by_its_growth_alarm_makes_up_for_nothing(self):
        # Its entries of today were read, but they are not published.
        self.start("malware")
        self.take_out("vieja")
        self.put("malware", "nueva", 0, 45,
                 growth_alarm={"group": "nueva", "max_entries": 30, "max_growth": 0.5})
        self.put("malware", "fija", 45, 145)
        for _ in range(3):
            self.assertEqual(self.ok()["incomplete"], ["malware"])
            self.assertIn("held nueva\n", self.ch.res.stdout)
            self.assertEqual(self.ch.entries("malware"), 100)

    def test_one_held_by_its_growth_alarm_lends_no_floor(self):
        # «nueva» was never published: its min_entries, over all there is, is not of this list.
        for kind in ("malware", "ads"):
            with self.subTest(kind=kind):
                self.start(kind, 45, 15)
                self.put(kind, "nueva", 500, 600, min_entries=90,
                         growth_alarm={"group": "nueva", "max_entries": 30, "max_growth": 0.5})
                for _ in range(3):
                    m = self.ok()
                    self.assertIn("held nueva\n", self.ch.res.stdout)
                    self.assertEqual((m.get("incomplete"), m.get("withheld")), (None, None))
                    self.assertEqual(self.ch.entries(kind), 60)
                # Nor beside one of the list that is held too.
                self.assertNotIn("withheld", self.ok("vieja:licence"))

    def test_the_size_is_still_compared(self):
        for kind in ("hashes", "ads"):
            with self.subTest(kind=kind):
                self.start(kind, 70, 30)
                self.take_out("vieja")
                self.put(kind, "nueva", 0, 70)
                for _ in range(2):
                    self.assertIn("list %s shrank from" % kind, self.refused("nueva:licence"))

    def test_the_size_is_compared_beside_a_new_source_though_none_is_gone(self):
        self.start("ads")
        (self.ch.root / "never-block.txt").write_text("".join("n%d.test\n" % i for i in range(80)), encoding="utf-8")
        self.put("ads", "nueva", 200, 300)
        self.assertIn("list ads shrank from", self.refused("nueva:licence"))

    def test_with_nothing_left_the_kind_is_withheld(self):
        self.start("hashes")
        self.take_out("vieja")
        self.take_out("fija")
        self.put("hashes", "nueva", 0, 100)
        for _ in range(2):
            self.assertEqual(self.ok("nueva:licence")["withheld"], ["hashes"])
            self.assertIn("kind_withheld hashes held=nueva entries=0 floor=1\n", self.ch.res.stdout)
            self.assertEqual(self.kept()["hashes"]["entries"], 100)
        self.assertNotIn("withheld", self.ok())

    def test_what_the_one_that_is_gone_corroborated_is_missed_too(self):
        # «cebo», of phishing, corroborated «vecinal», of malware; the one that stands in its place is held.
        alarm = {"max_removed_top10k": 10, "max_removed_share": 0.5}
        self.ch.source("cebo", "phishing", "domains", names("malo", 20))
        self.ch.source("vecinal", "malware", "domains", names("malo", 20), confidence="community", fp_alarm=alarm)
        self.ch.source("firme", "malware", "domains", names("peor", 30))
        self.ok()
        self.take_out("cebo")
        self.ch.source("cebo-2", "phishing", "domains", names("malo", 20))
        for grown in (30, 60):
            self.ch.download("firme", names("peor", grown))
            self.assertEqual(self.ok("cebo-2:licence")["incomplete"], ["phishing", "malware"])
            self.assertEqual(self.ch.entries("malware"), grown)
            self.assertEqual(self.kept()["malware"]["entries"], 50)
            self.assertNotIn("held vecinal", self.ch.res.stdout)
        self.assertNotIn("incomplete", self.ok())


class CameDuringAHold(Ranges):
    """A source that came in while another one was held is in no whole day of its own, and it is missed as the others."""

    def came(self, kind="hashes", n=100):
        """«vieja» (5 entries) and «fija» (95); with «vieja» held, «tarde» comes in and is published with `n`."""
        self.start(kind, 5, 95)
        self.assertNotIn("incomplete", self.ok("vieja:licence"))
        self.put(kind, "tarde", 100, 100 + n)
        for _ in range(2):
            self.assertNotIn("incomplete", self.ok("vieja:licence"))
            self.assertEqual(self.ch.entries(kind), 95 + n)

    def test_replaced_by_a_held_one(self):
        for kind, n in (("hashes", 100), ("hashes", 300), ("malware", 100)):
            with self.subTest(kind=kind, n=n):  # With 300, what is left is under half of the day before.
                self.came(kind, n)
                self.take_out("tarde")
                self.put(kind, "nueva", 100, 100 + n)
                for holds in (("vieja:licence", "nueva:licence"),) * 2 + (("nueva:licence",),) * 2:
                    self.assertEqual(self.ok(*holds)["incomplete"], [kind])
                    self.assertEqual(self.kept()[kind]["entries"], 100)
                self.assertNotIn("incomplete", self.ok())
                self.assertEqual(self.kept()[kind], {
                    "entries": 100 + n, "only": {"fija": 95, "nueva": n, "vieja": 5}})

    def test_held_and_with_another_id(self):
        self.came()
        self.assertEqual(self.ok("tarde:licence")["incomplete"], ["hashes"])
        self.take_out("tarde")
        self.put("hashes", "tarde-2", 100, 200)
        for _ in range(3):
            self.assertEqual(self.ok("tarde-2:licence")["incomplete"], ["hashes"])

    def test_taken_out_while_the_other_one_is_still_held(self):
        self.came()
        self.take_out("tarde")
        for _ in range(2):
            self.assertEqual(self.ok("vieja:licence")["incomplete"], ["hashes"])
        self.assertNotIn("incomplete", self.ok())

    def test_it_does_not_make_up_for_one_that_goes_later(self):
        self.came()
        self.take_out("fija")
        self.put("hashes", "nueva", 5, 100)
        self.assertEqual(self.ok("nueva:licence")["incomplete"], ["hashes"])

    def test_its_floor_is_not_that_of_the_day_the_list_is_compared_with(self):
        # What was published while it was in would be withheld on the day it is out too.
        self.start("hashes", 40, 60)
        self.ok("vieja:licence")
        self.put("hashes", "tarde", 100, 200, min_entries=90)
        self.ok("vieja:licence")
        self.assertIn("whole hashes entries=100 only=fija:60,tarde:100,vieja:40 joined=tarde\n", self.ch.res.stdout)
        for _ in range(3):
            m = self.ok("vieja:licence", "tarde:licence")
            self.assertEqual((m["incomplete"], m.get("withheld")), (["hashes"], None))
            self.assertEqual(self.ch.entries("hashes"), 60)
        # Whole, it is one more of them.
        self.ok()
        self.assertNotIn("joined=", self.ch.res.stdout)
        self.assertEqual(self.ok("vieja:licence", "tarde:licence")["withheld"], ["hashes"])

    def test_its_growth_alarm_does_not_stop_everything(self):
        self.start("ads", 40, 60)
        self.put("ads", "fija", 40, 100, min_entries=45)
        self.ok("vieja:licence")
        self.put("ads", "tarde", 100, 150, min_entries=37,
                 growth_alarm={"group": "tarde", "max_entries": 60, "max_growth": 0.5})
        self.ok("vieja:licence")
        self.assertEqual(self.ch.entries("ads"), 110)
        self.put("ads", "tarde", 100, 190, min_entries=37,
                 growth_alarm={"group": "tarde", "max_entries": 60, "max_growth": 0.5})
        for _ in range(3):
            self.assertNotIn("withheld", self.ok("vieja:licence"))
            self.assertIn("held tarde\n", self.ch.res.stdout)
            self.assertEqual(self.ch.entries("ads"), 60)

    def test_with_its_kind_withheld_it_never_came_in(self):
        self.start("hashes", 50, 50)
        self.put("hashes", "vieja", 0, 50, min_entries=60)
        self.assertEqual(self.ok("vieja:licence")["withheld"], ["hashes"])
        kept = self.kept()["hashes"]
        self.put("hashes", "tarde", 100, 105)
        self.assertEqual(self.ok("vieja:licence")["withheld"], ["hashes"])
        self.assertEqual(self.kept()["hashes"], kept)


class Moved(Days):
    """A source moved to a kind that is published, and held: that list never had it, and is not held back for it."""

    def test_its_floor_does_not_count_there(self):
        self.ch.source("fija", "ads", "domains", names("rotulo", 60))
        self.ch.source("propia", "trackers", "domains", names("rastro", 20))
        for kind in ("phishing", "trackers"):
            for reason in ("licence", "exclude_unreadable"):
                with self.subTest(kind=kind, reason=reason):
                    self.ch.published = None
                    self.ch.source("movida", "ads", "domains", names("anuncio", 40), min_entries=40)
                    self.ok()
                    self.ch.source("movida", kind, "domains", names("anuncio", 40), min_entries=40)
                    for _ in range(3):
                        self.assertNotIn("withheld", self.ok("movida:" + reason))
                        self.assertEqual(self.ch.entries(kind), 20)
                    self.ok()
                    self.assertEqual(self.ch.entries(kind), 60)
                    # From now on it is one of that list.
                    self.assertEqual(self.ch.build("movida:licence").returncode, 0, self.ch.res.stderr)
                    self.assertEqual(self.ch.manifest()["withheld"], [kind])

    def test_nor_in_a_list_with_only_the_entries_of_the_project(self):
        (self.ch.root / "own" / "trackers.txt").write_text(names("propio", 20), encoding="utf-8")
        self.ch.source("fija", "ads", "domains", names("rotulo", 60))
        self.ch.source("movida", "ads", "domains", names("anuncio", 40), min_entries=40)
        self.ok()
        self.ch.source("movida", "trackers", "domains", names("anuncio", 40), min_entries=40)
        for _ in range(3):
            self.assertNotIn("withheld", self.ok("movida:licence"))
            self.assertEqual(self.ch.entries("trackers"), 20)

    def test_suspected_it_stops_nothing_beside_another_held_one(self):
        self.ch.source("fija", "ads", "domains", names("rotulo", 60))
        self.ch.source("movida", "ads", "domains", names("anuncio", 40))
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)))
        self.ch.source("mucha", "malware", "domains", names("malo", 60))
        self.ch.source("poca", "malware", "domains", names("peor", 40))
        self.ok()
        self.ok("mucha:licence")
        self.ch.source("movida", "malware", "domains", names("anuncio", 40))
        # The last whole day of ads still has it, while «fija» is held.
        self.assertEqual(self.ok("mucha:licence", "fija:licence", "movida:exclude_unreadable")["incomplete"],
                         ["malware"])
        self.ok("mucha:licence", "fija:licence")
        # Published there, it is one of that list, though the last whole day had it not.
        self.ch.download("poca", names("peor", 20))
        self.assertIn("suspicious_hold_guts_kind malware",
                      self.refused("mucha:licence", "fija:licence", "movida:exclude_unreadable"))


class ReturningSource(Days):
    """A source that comes back is compared with the count kept from before the hold, not with nothing; one that is not
    fit yet stays out, and never stops the other lists."""

    def setUp(self):
        super().setUp()
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)))
        self.ok()

    def test_after_a_hold_for_permission(self):
        for _ in range(2):
            self.ok("grande:licence")
        self.ch.download("grande", hashes((0, 29)))
        for _ in range(3):
            self.stays_out("grande", "returned_short", "source grande shrank from 60 to 29 valid entries (below "
                                                       "--source-min-ratio 0.5)")
        self.ch.download("grande", hashes((0, 30)))
        self.assertNotIn("incomplete", self.ok())
        self.assertEqual(self.ch.entries("hashes"), 70)

    def test_it_is_said_as_any_other_held_source(self):
        self.ok("grande:licence")
        self.ok("grande:licence")
        said = self.ch.res.stdout
        self.ch.download("grande", hashes((0, 29)))
        self.ok()
        self.assertEqual(self.ch.res.stdout, said)

    def test_with_data_that_cannot_be_used(self):
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)), min_entries=30)
        self.ok("grande:licence")
        for text, why in (("", "has no valid entries"), (hashes((0, 29)), "below its min_entries 30"),
                          (hashes((0, 60)) + "<p>\n" * 61, "of 121 lines skipped")):
            self.ch.download("grande", text)
            self.stays_out("grande", "returned_unfit", why)
        self.ch.download("grande", hashes((0, 60)))
        self.assertNotIn("incomplete", self.ok())
        # In yesterday's list, the same data stops everything, as always.
        self.ch.download("grande", "")
        self.assertIn("source grande has no valid entries", self.refused())

    def test_one_of_two_held_sources_returns(self):
        self.ch.source("minima", "hashes", "hashes", hashes((100, 105)))
        self.ok()
        both = ("grande:licence", "minima:gone")
        self.assertEqual(self.ok(*both)["incomplete"], ["hashes"])
        # The big one is short: both stay out. Then it is back, and what the small one gave is under a tenth.
        self.ch.download("grande", hashes((0, 29)))
        self.stays_out("grande", "returned_short", "from 60 to 29", "minima:gone")
        self.ch.download("grande", hashes((0, 60)))
        self.assertNotIn("incomplete", self.ok("minima:gone"))
        self.assertEqual(self.ch.entries("hashes"), 100)
        self.assertEqual(self.kept()["hashes"]["entries"], 105)
        self.ok()
        # The small one back first: the big one is still missed.
        self.ok(*both)
        self.assertEqual(self.ok("grande:licence")["incomplete"], ["hashes"])
        self.ok()
        self.assertEqual(self.ch.entries("hashes"), 105)

    def test_a_short_source_that_was_not_held_still_stops_everything(self):
        self.ok("grande:licence")
        self.ch.download("grande", hashes((0, 29)))
        self.ch.download("chica", hashes((60, 79)))
        self.assertIn("source chica shrank from 40 to 19", self.refused())

    def test_after_its_whole_kind_was_withheld(self):
        for _ in range(2):
            self.assertEqual(self.ok("grande:licence", "chica:licence")["withheld"], ["hashes"])
        self.ch.download("chica", hashes((60, 79)))
        self.assertEqual(self.ok()["incomplete"], ["hashes"])
        self.assertEqual(self.ch.entries("hashes"), 60)
        self.ch.download("chica", hashes((60, 80)))
        self.assertNotIn("incomplete", self.ok())

    def test_with_its_kind_withheld_though_it_was_not_held(self):
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)), min_entries=10)
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)), min_entries=31)  # Floor 41.
        self.assertEqual(self.ok("grande:licence")["withheld"], ["hashes"])
        self.ch.download("chica", hashes((60, 79)))
        self.stays_out("chica", "returned_short", "from 40 to 19", "grande:licence")

    def test_after_a_hold_for_growth_it_is_not_compared_with_the_grown_count(self):
        self.ch.source("subida", "ads", "domains", names("anuncio", 40),
                       growth_alarm={"group": "subida", "max_entries": 5000, "max_growth": 0.5})
        self.ch.source("fija", "ads", "domains", names("rotulo", 60))
        self.ok()
        self.ch.download("subida", names("anuncio", 400))
        for _ in range(2):
            self.ok()
            self.assertIn("held subida\n", self.ch.res.stdout)
        self.ch.download("subida", names("anuncio", 39))
        self.ok()
        self.assertEqual(self.ch.entries("ads"), 99)
        self.ch.download("subida", names("anuncio", 19))
        self.assertIn("source subida shrank from 39 to 19", self.refused())

    def test_a_source_with_no_kept_count_is_new(self):
        self.ok("grande:licence")
        self.ch.source("otra", "hashes", "hashes", hashes((200, 201)))
        self.ok("grande:licence", "otra:licence")
        self.assertNotIn("held-baseline otra", self.ch.res.stdout)
        self.ok("grande:licence")


class CountsFile(Days):
    """source-counts.json missing or old on any day changes neither the mark nor what a source is compared with."""

    DAYS = 4  # The source is held on days 2 and 3 and returns on day 4.

    def life(self, lost):
        """The four days, without the file on the `lost` ones; then the source returns with one entry of 60."""
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)))
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)))
        self.ch.download("grande", hashes((0, 60)))
        self.ch.published = None
        self.ok()
        for day in range(2, self.DAYS + 1):
            if day in lost:
                self.ch.counts.unlink()
            if day < self.DAYS:
                self.assertEqual(self.ok("grande:licence")["incomplete"], ["hashes"], lost)
                self.assertIn("held-baseline grande entries=60\n", self.ch.res.stdout, lost)
                self.assertEqual(self.kept()["hashes"], {"entries": 100, "only": {"chica": 40, "grande": 60}}, lost)
        self.ch.download("grande", hashes((0, 1)))
        self.short(lost)

    def short(self, why):
        """A day with a source that comes back short: it stays out, and the list is never a whole one."""
        self.assertEqual(self.ok()["incomplete"], ["hashes"], why)
        self.assertEqual(self.ch.entries("hashes"), 40, why)
        self.assertEqual(self.kept()["hashes"]["entries"], 100, why)

    def test_missing_on_any_day_a_short_source_never_passes_as_whole(self):
        for lost in ((), (2,), (3,), (4,), (2, 3, 4)):
            with self.subTest(lost=lost):
                self.life(lost)

    def test_old_counts_never_take_the_mark_away(self):
        self.ch.source("grande", "hashes", "hashes", hashes((0, 10)))
        self.ch.source("chica", "hashes", "hashes", hashes((100, 200)))
        self.ok()
        old = self.ch.counts.read_bytes()
        self.ch.download("grande", hashes((0, 90)))
        self.ok()
        self.ch.counts.write_bytes(old)
        self.assertEqual(self.ok("grande:licence")["incomplete"], ["hashes"])
        self.assertIn("held-baseline grande entries=90\n", self.ch.res.stdout)

    def test_a_source_held_for_growth_returns_at_its_size_without_the_file(self):
        self.ch.source("subida", "ads", "domains", names("anuncio", 40),
                       growth_alarm={"group": "subida", "max_entries": 300, "max_growth": 0.5})
        self.ch.source("fija", "ads", "domains", names("rotulo", 60))
        self.ok()
        self.ch.download("subida", names("anuncio", 400))
        self.ok()
        self.assertIn("held subida\n", self.ch.res.stdout)
        self.ch.download("subida", names("anuncio", 40))
        self.ch.counts.unlink()
        self.ok()
        self.assertEqual(self.ch.entries("ads"), 100)

    def test_two_sources_with_one_url_and_one_of_them_held(self):
        url = "https://listas.example/comun"
        self.ch.source("grande", "hashes", "hashes", hashes((0, 60)), url=url)
        self.ch.source("chica", "hashes", "hashes", hashes((60, 100)), url=url)
        self.ok()
        for _ in range(3):
            self.ok("grande:licence")
        self.ch.download("grande", hashes((0, 29)))
        self.stays_out("grande", "returned_short", "from 60 to 29")
        self.ch.download("grande", hashes((0, 60)))
        self.ok()

    def test_the_first_publication_after_a_report_without_these_lines(self):
        self.ch.source("grande", "hashes", "hashes", hashes((0, 96)))
        self.ch.source("chica", "hashes", "hashes", hashes((96, 100)))
        path = self.ch.root / "sources.txt"

        def old():
            self.ok()
            path.write_text("".join(l for l in path.read_text(encoding="utf-8").splitlines(True)
                                    if l.startswith(("manifest-sha256 ", "source "))), encoding="utf-8")
        # Nothing held: as always, and the lines are there from that day on.
        old()
        self.assertNotIn("incomplete", self.ok())
        self.assertEqual(self.kept()["hashes"]["entries"], 100)
        # A source held that very day: its count is known, its part is not, so the list is marked until it returns.
        old()
        for _ in range(2):
            self.assertEqual(self.ok("chica:licence")["incomplete"], ["hashes"])
            self.assertIn("held-baseline chica entries=4\n", self.ch.res.stdout)
        self.assertNotIn("incomplete", self.ok())
        self.assertNotIn("incomplete", self.ok("chica:licence"))


class NewUrl(Days):
    """A source with another URL was in yesterday's list all the same: it is compared, and it is no new one."""

    def lists(self, kind, fmt, big, small):
        self.kind, self.fmt = kind, fmt
        self.ch.source("grande", kind, fmt, big)
        self.ch.source("chica", kind, fmt, small)
        self.ok()

    def move(self, text):
        self.ch.source("grande", self.kind, self.fmt, text, url="https://otra.example/grande")

    def test_short_or_unfit_it_stops_everything(self):
        for kind, fmt, some in (("hashes", "hashes", lambda n: hashes((0, n))),
                                ("ads", "domains", lambda n: names("anuncio", n))):
            with self.subTest(kind=kind):
                self.ch.published = None
                self.lists(kind, fmt, some(60), hashes((60, 100)) if kind == "hashes" else names("rotulo", 40))
                self.move(some(1))
                for _ in range(2):
                    self.assertIn("source grande shrank from 60 to 1", self.refused())
                self.ch.download("grande", "")
                self.assertIn("source grande has no valid entries", self.refused())
                self.ch.download("grande", some(60))
                self.ok()
                self.assertEqual(self.ch.entries(kind), 100)
                self.ch.sources = [s for s in self.ch.sources if s["kind"] != kind]

    def test_suspected_half_of_the_last_whole_day_counts(self):
        self.lists("hashes", "hashes", hashes((0, 60)), hashes((60, 100)))
        self.move(hashes((0, 60)))
        self.assertIn("suspicious_hold_guts_kind hashes", self.refused("grande:exclude_unreadable"))

    def test_out_yesterday_it_stays_out(self):
        self.lists("hashes", "hashes", hashes((0, 60)), hashes((60, 100)))
        self.ok("grande:licence")
        self.move(hashes((0, 1)))
        self.stays_out("grande", "returned_short", "from 60 to 1")


class IncompleteList(Days):
    """A list of danger published without a source that gave more than a tenth of it says so in the manifest."""

    def hashes_of(self, big, small):
        self.ch.source("grande", "hashes", "hashes", hashes(*big))
        self.ch.source("chica", "hashes", "hashes", hashes(*small))
        m = self.ok()
        self.assertNotIn("incomplete", m)

    def three_days(self, want, *holds):
        """`incomplete` is `want` on each day a source is held, with the same kept weight."""
        kept = self.kept()["hashes"]
        for _ in range(3):
            m = self.ok(*holds)
            self.assertNotIn("withheld", m)
            self.assertEqual(m.get("incomplete"), want)
            self.assertEqual(self.kept()["hashes"], kept)

    def test_more_than_a_tenth_is_marked_every_day_until_the_source_returns(self):
        self.hashes_of([(0, 89)], [(89, 100)])
        self.assertEqual(self.kept()["hashes"], {"entries": 100, "only": {"chica": 11, "grande": 89}})
        self.three_days(["hashes"], "chica:licence")
        self.assertNotIn("incomplete", self.ok())

    def test_exactly_a_tenth_is_not_marked(self):
        self.hashes_of([(0, 90)], [(90, 100)])
        self.three_days(None, "chica:licence")

    def test_only_what_no_other_source_gives_counts(self):
        self.hashes_of([(0, 95)], [(50, 100)])  # 50 hashes, 5 of its own.
        self.assertEqual(self.kept()["hashes"], {"entries": 100, "only": {"chica": 5, "grande": 50}})
        self.three_days(None, "chica:gone")

    def test_what_is_not_published_does_not_count(self):
        (self.ch.root / "hashes-allow.txt").write_text(hashes((95, 100)), encoding="utf-8")
        self.hashes_of([(0, 90)], [(90, 100)])
        self.assertEqual(self.kept()["hashes"], {"entries": 95, "only": {"chica": 5, "grande": 90}})
        self.three_days(None, "chica:licence")

    def test_two_held_sources_are_marked_whatever_they_weigh(self):
        self.ch.source("otra", "hashes", "hashes", hashes((98, 99)))
        self.hashes_of([(0, 98)], [(99, 100)])
        self.three_days(None, "chica:licence")
        self.three_days(["hashes"], "chica:licence", "otra:gone")

    def test_an_unknown_weight_is_marked(self):
        self.hashes_of([(0, 98)], [(99, 100)])
        path = self.ch.root / "sources.txt"
        text = path.read_text(encoding="utf-8")
        line = "whole hashes entries=99 only=chica:1,grande:98\n"
        self.assertIn(line, text)
        for other in ("", "whole hashes entries=99\n", "whole hashes entries=99 only=grande:98\n",
                      # A source of that day that is no longer configured: the share of the others is another.
                      "whole hashes entries=99 only=antigua:50,chica:1,grande:48\n"):
            path.write_text(text.replace(line, other), encoding="utf-8")
            self.assertEqual(self.ch.build("chica:licence").returncode, 0, self.ch.res.stderr)
            self.assertEqual(self.ch.manifest().get("incomplete"), ["hashes"], other)
        path.write_text(text, encoding="utf-8")
        self.assertNotIn("incomplete", self.ok("chica:licence"))

    def test_a_source_added_while_another_is_held(self):
        self.hashes_of([(0, 98)], [(99, 100)])
        self.ok("chica:licence")
        self.ch.source("nueva", "hashes", "hashes", hashes((200, 210)))
        self.assertNotIn("incomplete", self.ok("chica:licence"))
        # It has no weight yet: no whole day has seen it.
        self.assertEqual(self.ok("nueva:licence")["incomplete"], ["hashes"])
        self.ok()
        self.assertEqual(self.kept()["hashes"], {"entries": 109, "only": {"chica": 1, "grande": 98, "nueva": 10}})

    def test_less_than_half_of_the_last_whole_list_is_always_marked(self):
        self.hashes_of([(0, 96)], [(96, 100)])
        self.assertNotIn("incomplete", self.ok("chica:licence"))
        self.ch.download("grande", hashes((0, 49)))
        self.assertEqual(self.ok("chica:licence")["incomplete"], ["hashes"])

    def test_less_than_nine_tenths_of_the_last_whole_list_is_marked(self):
        # The held source gave a tenth, and the other one shrank within its own ratio meanwhile.
        self.hashes_of([(0, 90)], [(90, 100)])
        self.assertNotIn("incomplete", self.ok("chica:licence"))
        self.ch.download("grande", hashes((0, 89)))
        self.assertEqual(self.ok("chica:licence")["incomplete"], ["hashes"])
        self.ch.download("grande", hashes((0, 50)))
        self.assertEqual(self.ok("chica:licence")["incomplete"], ["hashes"])

    def test_what_the_held_source_corroborated_counts(self):
        # It gives 10 names alone and corroborates 40 of another source: half of the list goes with it.
        self.ch.source("firme", "malware", "domains", names("malo", 50))
        self.ch.source("vecinal", "malware", "domains", names("malo", 40), confidence="community")
        self.ch.source("otra", "malware", "domains", names("peor", 50))
        self.ok()
        self.assertEqual(self.kept()["malware"]["only"]["firme"], 10)
        self.assertEqual(self.ch.entries("malware"), 100)
        for _ in range(3):
            self.assertEqual(self.ok("firme:licence")["incomplete"], ["malware"])
            self.assertEqual(self.ch.entries("malware"), 50)

    def test_what_the_held_source_corroborated_is_missed_though_another_one_grows(self):
        self.ch.source("firme", "malware", "domains", names("malo", 40))
        self.ch.source("vecinal", "malware", "domains", names("malo", 40), confidence="community")
        self.ch.source("otra", "malware", "domains", names("peor", 60))
        self.ok()
        self.assertEqual(self.ok("firme:licence")["incomplete"], ["malware"])
        self.ch.download("otra", names("peor", 100))
        for _ in range(2):
            self.assertEqual(self.ok("firme:licence")["incomplete"], ["malware"])
            self.assertEqual(self.ch.entries("malware"), 100)
        self.assertNotIn("incomplete", self.ok())

    def test_what_it_gave_and_what_it_corroborated_are_added(self):
        # 8 names of its own and 8 that it corroborated, of 100: neither is over a tenth, and another source grows.
        self.ch.source("firme", "malware", "domains", names("malo", 16))
        self.ch.source("vecinal", "malware", "domains", names("malo", 8), confidence="community")
        self.ch.source("otra", "malware", "domains", names("peor", 84))
        self.ok()
        self.assertEqual((self.ch.entries("malware"), self.kept()["malware"]["only"]["firme"]), (100, 8))
        self.ch.download("otra", names("peor", 100))
        self.assertEqual(self.ok("firme:licence")["incomplete"], ["malware"])
        self.assertEqual(self.ch.entries("malware"), 100)

    def test_phishing_is_marked(self):
        self.ch.source("cebo", "phishing", "domains", names("cebo", 20))
        self.ok()
        self.assertEqual(self.ok("cebo:licence")["incomplete"], ["phishing"])
        self.assertNotIn("incomplete", self.ok())

    def test_a_hold_on_suspicion_is_marked_too(self):
        self.hashes_of([(0, 70)], [(70, 100)])
        self.three_days(["hashes"], "chica:exclude_unreadable")

    def test_the_lists_of_names(self):
        (self.ch.root / "never-block.txt").write_text(names("libre", 5), encoding="utf-8")
        for kind in ("malware", "ads"):
            self.ch.source("grande-" + kind, kind, "domains", names("malo", 90))
            self.ch.source("chica-" + kind, kind, "domains", names("peor", 9) + names("libre", 5))
        self.ok()
        self.assertEqual(self.kept()["malware"], {"entries": 99, "only": {"chica-malware": 9, "grande-malware": 90}})
        self.assertEqual(self.kept()["ads"], {"entries": 99, "from": ["chica-ads", "grande-ads"]})
        self.assertNotIn("incomplete", self.ok("chica-malware:licence"))
        # Ads give no alert: the list is published without its source and not marked.
        m = self.ok("grande-malware:licence", "grande-ads:licence")
        self.assertEqual(m["incomplete"], ["malware"])
        self.assertEqual([self.ch.entries(k) for k in ("malware", "ads")], [9, 9])

    def test_a_withheld_kind_is_never_also_incomplete(self):
        self.hashes_of([(0, 89)], [(89, 100)])
        m = self.ok("chica:licence", "grande:licence")
        self.assertEqual((m["withheld"], m.get("incomplete")), (["hashes"], None))

    def test_the_report_of_the_kept_weights(self):
        self.hashes_of([(0, 89)], [(89, 100)])
        line = "whole hashes entries=100 only=chica:11,grande:89\n"
        self.assertIn(line, self.ch.res.stdout)
        self.ok("chica:licence")
        self.assertIn(line, self.ch.res.stdout)


class OtherKind(Days):
    """A held source of a danger kind that corroborated a source of another one: that other list lacks something too."""

    def lists(self, community, own=30, **fields):
        """«vecinal», a community source of malware with `community` names that only «cebo», of phishing, corroborates."""
        self.ch.source("cebo", "phishing", "domains", names("malo", community))
        self.ch.source("vecinal", "malware", "domains", names("malo", community), confidence="community", **fields)
        if own:
            self.ch.source("firme", "malware", "domains", names("peor", own))
        self.ok()
        self.assertEqual(self.ch.entries("malware"), community + own)

    def test_it_is_marked_and_its_last_whole_day_is_kept(self):
        # From 150 to 30 too: it is not compared by size, and it stops no other list.
        for community in (20, 120):
            with self.subTest(community=community):
                self.ch.published = None
                self.lists(community)
                for hold in ("cebo:licence", "cebo:gone", "cebo:licence"):
                    self.assertEqual(self.ok(hold)["incomplete"], ["phishing", "malware"])
                    self.assertEqual(self.ch.entries("malware"), 30)
                    self.assertEqual(self.kept()["malware"]["entries"], community + 30)
                self.assertNotIn("incomplete", self.ok())
                self.assertEqual(self.ch.entries("malware"), community + 30)

    def test_with_nothing_left_it_is_withheld(self):
        self.lists(20, own=0)
        for _ in range(3):
            self.assertEqual(self.ok("cebo:licence")["withheld"], ["malware"])
            self.assertIn("kind_withheld malware held=cebo entries=0 floor=1\n", self.ch.res.stdout)
        self.assertNotIn("withheld", self.ok())

    def test_a_small_loss_is_not_marked(self):
        self.lists(5, own=95)
        self.assertEqual(self.ok("cebo:licence")["incomplete"], ["phishing"])
        self.assertEqual(self.ch.entries("malware"), 95)

    def test_what_it_lost_is_not_an_alarm_of_the_other_source(self):
        self.lists(120, fp_alarm={"max_removed_top10k": 10, "max_removed_share": 0.5})
        self.assertEqual(self.ok("cebo:licence")["incomplete"], ["phishing", "malware"])
        self.assertNotIn("held vecinal", self.ch.res.stdout)

    def test_it_is_missed_though_another_source_grows(self):
        self.lists(30, own=70)
        self.assertEqual(self.ok("cebo:licence")["incomplete"], ["phishing", "malware"])
        self.ch.download("firme", names("peor", 95))
        self.assertEqual(self.ok("cebo:licence")["incomplete"], ["phishing", "malware"])
        self.assertEqual(self.ch.entries("malware"), 95)

    def test_without_a_last_whole_day_it_is_marked(self):
        self.lists(5, own=95)
        path = self.ch.root / "sources.txt"
        path.write_text("".join(l for l in path.read_text(encoding="utf-8").splitlines(True)
                                if not l.startswith("whole ")), encoding="utf-8")
        for _ in range(2):
            self.assertEqual(self.ok("cebo:licence")["incomplete"], ["phishing", "malware"])

    def test_the_other_source_still_raises_its_alarm_for_what_is_its_own(self):
        self.lists(120, fp_alarm={"max_removed_top10k": 10, "max_removed_share": 0.5})
        self.ch.download("vecinal", names("malo", 40) + "".join("a%d.marca-de-prueba.test\n" % i for i in range(80)))
        self.assertIn("suspicious_hold_guts_kind malware", self.refused("cebo:licence"))

    def test_a_new_source_suspected_corroborated_nothing(self):
        self.lists(20)
        self.ch.source("nueva", "phishing", "domains", names("malo", 300),
                       growth_alarm={"group": "nueva", "max_entries": 100, "max_growth": 0.5})
        for _ in range(2):
            self.assertNotIn("incomplete", self.ok())
            self.assertEqual(self.kept()["malware"]["entries"], 50)
        # The list is still a whole one without it, and the other source answers for all it loses.
        self.ch.download("firme", names("peor", 40))
        self.ok()
        self.assertEqual(self.kept()["malware"]["entries"], 60)
        self.ch.source("vecinal", "malware", "domains", names("malo", 20) + names("solo", 60), confidence="community",
                       fp_alarm={"max_removed_top10k": 10, "max_removed_share": 0.5})
        self.ok()
        self.assertIn("held vecinal\n", self.ch.res.stdout)

    def test_a_source_that_could_not_corroborate_it_changes_nothing(self):
        self.ch.source("cebo", "phishing", "domains", names("malo", 20))
        self.ch.source("copia", "malware", "domains", names("estafa", 20), confidence="community", copies=["cebo"])
        self.ch.source("firme", "malware", "domains", names("peor", 30))
        self.ok()
        self.ch.download("firme", names("peor", 40))
        self.assertEqual(self.ok("cebo:licence")["incomplete"], ["phishing"])
        self.assertEqual(self.kept()["malware"]["entries"], 60)
        # And a kind with confirmed sources only needs nobody.
        self.ch.source("copia", "malware", "domains", names("estafa", 20))
        self.ch.download("firme", names("peor", 45))
        self.ok("cebo:licence")
        self.assertEqual(self.kept()["malware"]["entries"], 65)


if __name__ == "__main__":
    unittest.main()
