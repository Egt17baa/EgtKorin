#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""scripts/carry_lists.py apart from the builds of several days (test_held_source_days.py KeptList): the switch, what may
be published, what a list already published has to be, and the steps of the workflow. Made-up names; no network."""
import contextlib
import copy
import datetime
import io
import json
import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import carry_lists as cl  # noqa: E402
import check_live_release as clr  # noqa: E402
import cross_check_sources as ccs  # noqa: E402
import fp_triage  # noqa: E402
import plan_publish as pp  # noqa: E402
import publish_lists as pl  # noqa: E402
import test_publish_lists as tpl  # noqa: E402
from test_lists_workflow import run_commands  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MIT = {"name": "a", "url": "https://listas.example/a", "license": "MIT"}
GPL = {"name": "g", "url": "https://listas.example/g", "license": "GPL-3.0-only"}


def entry(kind, data=b"AAA", sources=(MIT,)):
    sha = tpl.sha(data)
    return {"id": kind, "kind": kind, "file": "%s-%s.kfl" % (kind, sha[:16]), "sha256": sha, "size": len(data),
            "sources": list(sources)}


def manifest(day, *lists, **extra):
    return dict({"format": 1, "generated_at": "2026-01-%02dT04:00:00Z" % day, "lists": list(lists)}, **extra)


def carried(kind, day):
    return {"kind": kind, "generated_at": "2026-01-%02dT04:00:00Z" % day}


def report(*kept):
    return "source a entries=3 skipped=0\n" + "".join(
        "kept %(kind)s generated_at=%(generated_at)s\n" % c for c in kept) + tpl.RETIRADA + "publishable true\n"


class On(unittest.TestCase):
    def setUp(self):
        on = mock.patch.object(cl, "WRITE_CARRIED", True)
        on.start()
        self.addCleanup(on.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)


class Switch(unittest.TestCase):
    def test_it_is_off(self):
        self.assertIs(cl.WRITE_CARRIED, False)
        # Nothing but the constant turns it on.
        for path in sorted((ROOT / "scripts").glob("*.py")) + sorted((ROOT / ".github/workflows").glob("*.yml")):
            if not path.name.startswith("test_"):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(text.count("WRITE_CARRIED ="), 1 if path.name == "carry_lists.py" else 0, path.name)

    def test_off_what_was_built_is_not_touched(self):
        with tempfile.TemporaryDirectory() as d:
            raw = json.dumps(manifest(2, entry("phishing"), withheld=["ads"])).encode()
            Path(d, "manifest.json").write_bytes(raw)
            built = "source a entries=3 skipped=0\nheld b\npublishable true\n"
            before = mock.Mock(side_effect=AssertionError)
            self.assertEqual(cl.apply(d, built, before, [], {"b": "unreachable"}, "0" * 64, set(), None, None),
                             built + "inputs sha256=%s\n" % ("0" * 64))
            self.assertEqual(Path(d, "manifest.json").read_bytes(), raw)

    def test_off_a_manifest_that_has_it_is_not_published(self):
        new = manifest(2, entry("ads"), carried=[carried("ads", 1)])
        self.assertEqual(cl.problems(new, manifest(1, entry("ads")), report(carried("ads", 1))),
                         ["carried: it is not written yet"])


class Problems(On):
    """What publish_lists.py asks of the manifest before it writes anything."""

    def ask(self, new, old, *kept):
        return cl.problems(new, old, report(*kept))

    def test_the_date_is_the_one_it_was_published_with(self):
        new = lambda at, day=3: manifest(day, entry("ads"), entry("phishing", b"P"), carried=[carried("ads", at)])  # noqa: E731
        old = manifest(2, entry("ads"), entry("phishing", b"O"))
        self.assertEqual(self.ask(new(2), old, carried("ads", 2)), [])
        # Kept for the second day, it is not of the manifest of yesterday.
        again = manifest(2, entry("ads"), carried=[carried("ads", 1)])
        self.assertEqual(self.ask(new(1), again, carried("ads", 1)), [])
        for at, was in ((2, again), (1, old)):
            self.assertIn("its date is not the one", self.ask(new(at), was, carried("ads", at))[0])

    def test_seven_days_at_most(self):
        old = manifest(1, entry("ads"))
        new = manifest(8, entry("ads"), carried=[carried("ads", 1)])
        self.assertEqual(self.ask(new, old, carried("ads", 1)), [])
        new["generated_at"] = "2026-01-08T04:00:01Z"
        self.assertIn("too old", self.ask(new, old, carried("ads", 1))[0])
        new["generated_at"] = "2026-01-01T04:00:00Z"
        self.assertIn("not older than the manifest", self.ask(new, old, carried("ads", 1))[0])

    def test_it_is_the_file_that_people_have(self):
        new = manifest(2, entry("ads"), carried=[carried("ads", 1)])
        other = entry("ads", sources=[dict(MIT, license="ISC")])
        for old in (manifest(1, entry("ads", b"B")), manifest(1, other), manifest(1, entry("phishing"))):
            self.assertIn("not the list of the previous", self.ask(new, old, carried("ads", 1))[0])
        self.assertIn("without a verified previous", self.ask(new, None, carried("ads", 1))[0])
        was = manifest(1, entry("ads"), incomplete=["ads"])
        self.assertIn("incomplete", self.ask(new, was, carried("ads", 1))[0])
        self.assertEqual(self.ask(dict(new, incomplete=["ads"]), was, carried("ads", 1)), [])
        psl = manifest(2, entry("psl"), carried=[carried("psl", 1)])
        self.assertIn("not the list", self.ask(psl, manifest(1, entry("psl")), carried("psl", 1))[0])

    def test_the_build_and_the_manifest_say_the_same(self):
        old = manifest(1, entry("ads"))
        new = manifest(2, entry("ads"))
        self.assertEqual(self.ask(new, old), [])
        self.assertNotEqual(self.ask(new, old, carried("ads", 1)), [], "an old list that is not said")
        self.assertNotEqual(self.ask(dict(new, carried=[carried("ads", 1)]), old), [])
        for bad in ({}, "ads", ["ads"], [{"kind": "ads"}], [carried("ads", 1)] * 2, [carried("futuro", 1)],
                    [dict(carried("ads", 1), generated_at="ayer")], [dict(carried("ads", 1), x=1)]):
            self.assertEqual(self.ask(dict(new, carried=bad), old), ["carried: unreadable"])


class KeptFiles(On):
    def files(self, item, have, clean=True):
        return cl.kept_files(item, have.get, lambda kind, data: clean)

    def test_the_file_is_the_one_of_the_manifest(self):
        ads = entry("ads")
        self.assertEqual(self.files(ads, {ads["file"]: b"AAA"}), {ads["file"]: b"AAA"})
        for have in ({}, {ads["file"]: b"AAB"}, {ads["file"]: b"AAAA"}):
            self.assertEqual(self.files(ads, have), {})
        self.assertEqual(self.files(dict(ads, file="../x"), {"../x": b"AAA"}), {})

    def test_only_a_danger_list_is_looked_up(self):
        for kind, want in (("phishing", 0), ("malware", 0), ("ads", 1)):
            item = entry(kind)
            self.assertEqual(len(self.files(item, {item["file"]: b"AAA"}, clean=False)), want, kind)

    def test_a_copyleft_list_goes_with_its_own_source(self):
        listed = tpl.compile_list(self.dir, "domains", "t.example\nu.example\n")
        item = entry("trackers", listed, [GPL])
        name = pl.source_asset_name(item["file"])

        def asset(text):
            path = self.dir / "entries-trackers.txt"
            path.write_text(text, encoding="utf-8")
            return pl.source_bundle("trackers", [path], {"kind": "trackers"})
        good = {item["file"]: listed, name: asset("t.example\nu.example\n")}
        self.assertEqual(self.files(item, good), good)
        for bad in (None, b"x", asset("t.example\n"), asset("t.example\nu.example\nv.example\n")):
            self.assertEqual(self.files(item, dict(good, **{name: bad})), {})


class Apply(On):
    """apply() over what korin wrote; the builds themselves are in test_held_source_days.py."""

    def after(self, day=2, holds=None, digest="0" * 64, now_digest="0" * 64, dated=("a",), built=True, clean=True,
              kind="phishing"):
        prev, out, dump = (self.dir / n for n in ("prev", "out", "dump"))
        for d in (prev, out, dump):
            d.mkdir(exist_ok=True)
        old = manifest(1, entry(kind), entry("psl", b"P"))
        raw = json.dumps(old).encode()
        (prev / "manifest.json").write_bytes(raw)
        was = "source a entries=3 skipped=0\ninputs sha256=%s\npublishable true\n" % digest
        (prev / "build.out").write_text(pp.stamp(was, raw), encoding="utf-8")
        new = manifest(day, *([entry(kind, b"less")] if built else []), entry("psl", b"Q"),
                       **({"incomplete": [kind]} if built else {"withheld": [kind]}))
        (out / "manifest.json").write_text(json.dumps(new))
        if built:
            (out / entry(kind, b"less")["file"]).write_bytes(b"less")
            (dump / (kind + ".txt")).write_text("x\n")
        sources = [dict(MIT, id="a", kind=kind), dict(MIT, id="p", kind="psl", name="p")]
        holds = {"a": "unreachable"} if holds is None else holds
        text = "".join("held %s\n" % i for i in holds) + "source p entries=3 skipped=0\npublishable true\n"
        text = cl.apply(out, text, cl.Before(prev), sources, holds, now_digest, set(dated),
                        {entry(kind)["file"]: b"AAA"}.get, lambda kind, data: clean, dump)
        doc = json.loads((out / "manifest.json").read_bytes())
        self.assertEqual(cl.problems(doc, old, text), [])
        self.assertTrue(text.endswith("publishable true\n"))
        return doc, text, sorted(p.name for p in out.glob("*.kfl")), list(dump.iterdir())

    def test_kept(self):
        for built in (True, False):
            doc, text, files, dumps = self.after(built=built)
            self.assertEqual([l["kind"] for l in doc["lists"]], ["phishing", "psl"])
            self.assertEqual(doc["carried"], [carried("phishing", 1)])
            self.assertFalse({"withheld", "incomplete"} & set(doc))
            self.assertEqual((files, dumps), ([entry("phishing")["file"]], []))
            self.assertIn("source a entries=3 skipped=0\n", text)
            self.assertNotIn("held a", text)

    def test_withheld(self):
        for args in ({"now_digest": "1" * 64}, {"digest": "1" * 64}, {"dated": ()}, {"clean": False}):
            with self.subTest(args):
                doc, text, files, dumps = self.after(**args)
                self.assertEqual((doc["withheld"], [l["kind"] for l in doc["lists"]]), (["phishing"], ["psl"]))
                self.assertFalse({"carried", "incomplete"} & set(doc))
                self.assertEqual((files, dumps), ([], []))
                self.assertIn("held a\n", text)
                self.assertIn("kind_withheld phishing held=a entries=0 floor=1\n", text)

    def test_any_other_hold_is_not_for_it(self):
        # A withdrawal, a licence or a source that is gone: what korin built without it stays as it is.
        for reason in ("licence", "gone", "unverified", "stale"):
            doc, text, files, _ = self.after(holds={"a": reason})
            self.assertNotIn("carried", doc)
            self.assertEqual(files, [entry("phishing", b"less")["file"]])

    def test_neither_for_a_kind_that_is_never_kept(self):
        for kind in ("stalkerware",):
            self.assertNotIn("carried", self.after(kind=kind)[0])
        self.assertEqual(set(cl.KINDS) - set(cl.KEPT_KINDS), {"stalkerware", "psl"})

    def test_after_seven_days_it_is_what_korin_built(self):
        self.assertIn("carried", self.after(day=8)[0])
        self.assertEqual(self.after(day=9)[0]["incomplete"], ["phishing"])


class Digest(unittest.TestCase):
    def test_any_file_of_the_own_data_changes_it(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name in ("data/lists/ads.txt", "data/keys/lists.pub", "data/sources.json", cl.LICENCE_PRINTS):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("a", encoding="utf-8")
            seen = {cl.inputs_digest(root)}
            self.assertEqual(seen, {cl.inputs_digest(root)})
            for name in ("data/lists/ads.txt", "data/keys/lists.pub", "data/sources.json", cl.LICENCE_PRINTS,
                         "data/keys/lists-previous.pub"):
                (root / name).write_text("b", encoding="utf-8")
                seen.add(cl.inputs_digest(root))
            self.assertEqual(len(seen), 6)
            (root / cl.LICENCE_PRINTS).unlink()
            with self.assertRaises(OSError):
                cl.inputs_digest(root)

    def test_what_takes_names_out_is_in_data(self):
        for name in ("never-block.txt", "falsos-positivos.txt", "excepciones-anuncios-rastreo.txt", "hashes-allow.txt",
                     "no-precaucion.txt", "sources.json", "marcas.json", "keys/lists.pub"):
            self.assertTrue((ROOT / "data" / name).is_file(), name)
        self.assertTrue((ROOT / cl.LICENCE_PRINTS).is_file())
        self.assertRegex(cl.inputs_digest(ROOT), r"^[0-9a-f]{64}$")


class Commands(On):
    def files(self, before):
        d = self.dir / "prev"
        d.mkdir()
        raw = json.dumps(before).encode()
        (d / "manifest.json").write_bytes(raw)
        (d / "build.out").write_text(pp.stamp(report(), raw), encoding="utf-8")
        (self.dir / "sources.json").write_text(json.dumps({"sources": [dict(MIT, id="a", kind="ads")]}))
        (self.dir / "holds.txt").write_text("a:unreachable\n")
        return ["--sources", str(self.dir / "sources.json"), "--holds", str(self.dir / "holds.txt"), "--before", str(d)]

    def main(self, *argv):
        out, err = [], io.StringIO()
        with contextlib.redirect_stderr(err):
            return cl.main([str(a) for a in argv], out.append), out, err.getvalue()

    def test_names_are_those_of_the_kinds_that_are_down(self):
        args = self.files(manifest(1, entry("ads"), entry("phishing", b"P")))
        ads = entry("ads")["file"]
        release = self.dir / "rel.json"
        release.write_text(json.dumps({"assets": [{"name": ads, "state": "uploaded"}]}))
        self.assertEqual(self.main("names", *args, "--release", release), (0, [ads], ""))
        release.write_text(json.dumps({"assets": [{"name": ads, "state": "starter"}]}))
        self.assertEqual(self.main("names", *args, "--release", release), (0, [], ""))
        with mock.patch.object(cl, "WRITE_CARRIED", False):
            self.assertEqual(self.main("names", *args, "--release", "/nothing"), (0, [], ""))

    def test_what_cannot_be_read_stops_the_run(self):
        args = self.files(manifest(1, entry("ads")))
        (self.dir / "prev" / "build.out").write_text("source a entries=3 skipped=0\n")
        code, out, err = self.main("names", *args, "--release", "/nothing")
        self.assertEqual((code, out), (1, []))
        self.assertNotIn("listas.example", err)

    def test_apply_as_the_workflow_calls_it(self):
        # Its own line of lists.yml, over the files of this repository and a danger list: kept, unless it has a name of
        # the day's references (here, of data/never-block.txt).
        line = next(c for n, c in run_commands("lists.yml") if n == "build lists" and "carry_lists.py apply" in c)
        never = "connectivitycheck.gstatic.com"  # of data/never-block.txt and of no other reference
        self.assertIn(never, (ROOT / "data/never-block.txt").read_text(encoding="utf-8").split("\n"))
        for listed, kept in (("estafa.test\n", True), (never + "\n", False)):
            with self.subTest(kept=kept), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                for name in ("prev", "out", "kept", "downloads", "fp-dump"):
                    (d / name).mkdir()
                data = tpl.compile_list(d, "domains", listed)
                item, source = entry("phishing", data), dict(MIT, id="a", kind="phishing")
                raw = json.dumps(manifest(1, item, entry("psl"))).encode()
                (d / "prev/manifest.json").write_bytes(raw)
                was = "source a entries=1 skipped=0\ninputs sha256=%s\npublishable true\n" % cl.inputs_digest(ROOT)
                (d / "prev/build.out").write_text(pp.stamp(was, raw), encoding="utf-8")
                (d / "kept" / item["file"]).write_bytes(data)
                (d / "out/manifest.json").write_text(json.dumps(manifest(2, entry("psl"), withheld=["phishing"])))
                (d / "build.out").write_text("held a\nsource p entries=1 skipped=0\npublishable true\n")
                (d / "holds.txt").write_text("a:unreachable\n")
                (d / "upstream.json").write_text(json.dumps({"upstream_changed_at": {"a": "2026-01-01"}}))
                (d / "sources.json").write_text(json.dumps({"sources": [source]}))
                (d / "downloads/publicsuffix-list").write_text("// ===BEGIN ICANN DOMAINS===\ntest\ncom\n// ===END ICANN DOMAINS===\n"
                    "// ===BEGIN PRIVATE DOMAINS===\nalojamiento.test\n// ===END PRIVATE DOMAINS===\n")
                (d / "crux.csv").write_text("origin,rank\nhttps://www.conocida.test,1000\n")
                line_ = line.replace('"${before[@]}"', "--before %s/prev" % d).replace("data/sources.json", "%s/sources.json" % d)
                for var, value in (("$RUNNER_TEMP", str(d)), ("$out", str(d / "out")), ("$POPULARITY", str(d / "crux.csv"))):
                    line_ = line_.replace(var, value)
                args = shlex.split(line_)
                self.assertEqual(args[:3], ["python3", "-I", "scripts/carry_lists.py"])
                here = os.getcwd()
                os.chdir(ROOT)
                try:
                    code, out, err = self.main(*args[3:])
                finally:
                    os.chdir(here)
                self.assertEqual((code, out, err), (0, [], ""))
                doc = json.loads((d / "out/manifest.json").read_bytes())
                self.assertEqual("carried" in doc, kept)
                self.assertEqual(doc.get("withheld"), None if kept else ["phishing"])
                self.assertEqual((d / "out" / item["file"]).exists(), kept)

    def test_the_summary_counts_the_three(self):
        m = self.dir / "m.json"
        m.write_text(json.dumps(manifest(2, entry("ads"), entry("phishing"), withheld=["hashes"],
                                         carried=[carried("ads", 1)])))
        self.assertEqual(self.main("count", "--manifest", m), (0, [
            "- Lists of today: 1", "- Lists kept from an earlier publication: 1 (ads of 2026-01-01)",
            "- Lists withheld: 1 (hashes)"], ""))

    def test_whole(self):
        now = datetime.datetime(2026, 1, 2, 16, tzinfo=datetime.timezone.utc)
        good = manifest(2, entry("ads"))
        self.assertTrue(cl.is_whole_today(good, report(), now))
        self.assertFalse(cl.is_whole_today(manifest(1, entry("ads")), report(), now))
        for field in ("carried", "withheld", "incomplete"):
            self.assertFalse(cl.is_whole_today(dict(good, **{field: ["x"]}), report(), now), field)
        self.assertFalse(cl.is_whole_today(good, "held a\n" + report(), now))

    def test_whole_command_says_no_to_what_it_cannot_read(self):
        args = self.files(manifest(1, entry("ads")))[-1:]
        release = self.dir / "release.json"
        release.write_text(json.dumps({"body": "notes"}))
        args += ["--release", release, "--repo", "o/r"]
        asked, defects = [], []
        patch = mock.patch("publish_lists.published_defects", lambda *a: asked.append(a) or defects)
        patch.start()
        self.addCleanup(patch.stop)
        self.assertEqual(self.main("whole", "--before", *args)[:2], (0, ["whole=false"]))
        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT00:00:00Z")
        raw = json.dumps(dict(manifest(1, entry("ads")), generated_at=today)).encode()
        (self.dir / "prev" / "manifest.json").write_bytes(raw)
        self.assertEqual(self.main("whole", "--before", *args)[:2], (0, ["whole=false"]), "the report of another")
        (self.dir / "prev" / "build.out").write_text(pp.stamp(report(), raw), encoding="utf-8")
        self.assertEqual(asked, [], "not of today: nothing else to look at")
        self.assertEqual(self.main("whole", "--before", *args), (0, ["whole=true"], ""))
        self.assertEqual(asked, [(str(args[0]), "notes", "o/r")])
        # Its manifest, signature and report are of today, and something else of it is not there.
        defects.append("list-licences.json")
        code, out, err = self.main("whole", "--before", *args)
        self.assertEqual((code, out), (0, ["whole=false"]))
        self.assertIn("::warning::what is published today is not whole: list-licences.json", err)
        defects.clear()
        for text in ("", "[]", "{"):
            release.write_text(text)
            self.assertEqual(self.main("whole", "--before", *args)[:2], (0, ["whole=false"]), text)
        self.assertEqual(self.main("whole", "--before", self.dir / "no", *args[1:])[:2], (0, ["whole=false"]))


class Publish(On):
    """publish_lists.py with a list kept from before."""

    def publish(self, on=True, previous=True, kept=carried("ads", 3)):
        d = self.dir / "out"
        d.mkdir(exist_ok=True)
        files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "malware-bbbbbbbbbbbbbbbb.khs": b"BBBB"}
        tpl.make_dir(d, files)
        new = json.loads((d / "manifest.json").read_bytes())
        old = dict(copy.deepcopy(new), generated_at="2026-12-03T04:00:00Z")
        new["carried"] = [dict(kept, generated_at="2026-12-%sZ" % kept["generated_at"][8:-1])]
        raw = json.dumps(new).encode()
        (d / "manifest.json").write_bytes(raw)
        (d / "build.out").write_text(pp.stamp(report(*new["carried"]), raw), encoding="utf-8")
        (self.dir / "prev.json").write_text(json.dumps(old))
        (self.dir / "NOTICE").write_bytes(tpl.NOTICE)
        api = tpl.FakeApi(release=False)
        extra = ["--previous-manifest", str(self.dir / "prev.json")] if previous else []
        with mock.patch.object(cl, "WRITE_CARRIED", on):
            code, _, err = tpl.run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.dir / "NOTICE"),
                                    "--expect-live", "none", *extra], api=api, environ={})
        return code, err, api

    def test_it_is_published_and_the_notes_say_its_date(self):
        code, err, api = self.publish()
        self.assertEqual(code, 0, err)
        self.assertIn(pl.KEPT_KIND_LINE % {"kind": "ads", "date": "2026-12-03"}, api.body)

    def test_nothing_is_published_if_it_cannot_be_checked(self):
        for args in ({"on": False}, {"previous": False}, {"kept": carried("ads", 2)}):
            code, err, api = self.publish(**args)
            self.assertEqual((code, api.ops()), (1, []), args)
            self.assertIn("carried", err)


class Readers(On):
    def test_the_exit_gate_asks_no_dump_of_a_kept_list(self):
        raw = json.dumps(manifest(2, entry("phishing"), entry("malware"), carried=[carried("malware", 1)])).encode()
        self.assertEqual(ccs.carried_kinds(raw), {"malware"})
        (self.dir / "phishing.txt").write_text("a.example\n")
        self.assertEqual(ccs.dump_problems(self.dir, {"phishing", "malware"}, {"malware"}), [])
        self.assertEqual(ccs.dump_problems(self.dir, {"phishing", "malware"}), [("malware", "missing")])
        with self.assertRaises(ccs.GateError):
            ccs.carried_kinds(json.dumps(manifest(2, entry("ads"), carried=["ads"])).encode())

    def test_the_answers_to_reports_say_nothing_of_a_kept_list(self):
        from test_fp_triage import VIAS, release
        listed = {"phishing": [("a.test", False)], "ads": [("b.test", False)]}
        rel = release(lists=listed, manifest_extra={"carried": [
            {"kind": "phishing", "generated_at": "2026-12-18T04:41:00Z"}]})
        self.assertNotIsInstance(rel, fp_triage.Unreadable)
        for name in ("a.test", "b.test", "c.test"):
            self.assertIs(fp_triage.lookup(rel, name, VIAS), fp_triage.UNKNOWN, name)
        for bad in ("phishing", ["phishing"], [{"kind": "phishing", "generated_at": "x"}],
                    [{"kind": "malware", "generated_at": "2026-12-18T04:41:00Z"}] * 2):
            self.assertIsInstance(release(lists=listed, manifest_extra={"carried": bad}), fp_triage.Unreadable)

    def test_the_sources_of_a_kept_list_are_not_made_again(self):
        listed = tpl.compile_list(self.dir, "domains", "t.example\n")
        item = entry("trackers", listed, [GPL])
        (self.dir / item["file"]).write_bytes(listed)
        (self.dir / "manifest.json").write_text(json.dumps(manifest(2, item, carried=[carried("trackers", 1)])))
        (self.dir / "sources.json").write_text(json.dumps({"sources": [dict(GPL, id="g", kind="trackers")]}))
        make = lambda: pl.make_sources(self.dir, self.dir / "dl", self.dir / "sources.json", self.dir, "korin 1",  # noqa: E731
                                       "c" * 40, out=lambda *_: None)
        with self.assertRaises(pl.PublishError):
            make()
        (self.dir / pl.source_asset_name(item["file"])).write_bytes(b"its own")
        self.assertEqual(make(), [])

    def test_a_reference_name_is_found_in_a_kept_list(self):
        # The same look-up as the check of the live release.
        parsed = fp_triage._kfl(tpl.compile_list(self.dir, "domains", "t.example\n"))
        self.assertTrue(clr.blocks(parsed, "t.example"))
        self.assertFalse(clr.blocks(parsed, "u.example"))


if __name__ == "__main__":
    unittest.main()
