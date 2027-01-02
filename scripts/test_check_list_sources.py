#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The release of an APK carries the licences of its lists and the sources of the copyleft ones
(scripts/check_list_sources.py and the steps of release.yml). Made-up lists."""
import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_list_sources as cls  # noqa: E402
import publish_lists as pl  # noqa: E402
from test_publish_lists import compile_list  # noqa: E402
from test_jdk import steps  # noqa: E402
from test_workflow_needs import job_block  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MIT = {"name": "a", "url": "https://listas.example/a", "license": "MIT"}
GPL = {"name": "g", "url": "https://listas.example/g", "license": "GPL-3.0-only"}
ADS, TRACKERS = "ads-aaaaaaaaaaaaaaaa.kfl", "trackers-bbbbbbbbbbbbbbbb.kfl"
SOURCE = "source-trackers-bbbbbbbbbbbbbbbb.tar.gz"


def manifest():
    return {"format": 1, "generated_at": "2026-01-02T04:00:00Z", "lists": [
        {"id": k, "kind": k, "file": f, "sha256": "0" * 64, "size": 1, "sources": [s]}
        for k, f, s in (("ads", ADS, MIT), ("trackers", TRACKERS, GPL))]}


class Folder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dir = self.root / "legal"
        self.dir.mkdir()
        self.list = compile_list(self.root, "domains", "a.example\nb.example\n")
        self.source(self.bundle())

    def bundle(self, kind="trackers", names="a.example\nb.example\n"):
        text = self.root / ("entries-%s.txt" % kind)
        text.write_text(names)
        return pl.source_bundle(kind, [text], {"kind": kind})

    def source(self, data):
        """`data` as the source, and the licences that go with it."""
        self.write(SOURCE, data)
        self.write(pl.LIST_LICENCES, pl.list_licences_json(pl.list_rows(manifest()), {SOURCE: data}))

    def write(self, name, data):
        (self.dir / name).write_bytes(data)

    def check(self, doc=None):
        apk = self.root / "a.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("assets/lists/manifest.json", json.dumps(manifest() if doc is None else doc))
            if self.list is not None:
                z.writestr("assets/lists/" + TRACKERS, self.list)
        return cls.main(["--apk", str(apk), "--dir", str(self.dir)], out=lambda _: None)

    def test_whole(self):
        self.assertEqual(self.check(), 0)

    def test_the_licences_are_always_there(self):
        (self.dir / pl.LIST_LICENCES).unlink()
        self.assertEqual(self.check(), 1)
        # Also when no list is copyleft.
        (self.dir / SOURCE).unlink()
        doc = manifest()
        doc["lists"].pop()
        self.assertEqual(self.check(doc), 1)
        self.write(pl.LIST_LICENCES, pl.list_licences_json(pl.list_rows(doc), {}))
        self.assertEqual(self.check(doc), 0)

    def test_a_source_missing_or_other(self):
        self.write(SOURCE, b"another")
        self.assertEqual(self.check(), 1)
        (self.dir / SOURCE).unlink()
        self.assertEqual(self.check(), 1)

    def test_a_source_that_is_not_what_it_says(self):
        # With its own SHA-256 in list-licences.json: what is inside is looked at.
        for bad in (b"", b"its source", self.bundle()[:-20], self.bundle(kind="ads"), self.bundle(names="a.example\n"),
                    self.bundle(names="a.example\nb.example\nc.example\n")):
            self.source(bad)
            self.assertEqual(self.check(), 1, bad[:12])
        self.source(self.bundle())
        self.assertEqual(self.check(), 0)
        for other in (None, b"", compile_list(self.root, "domains", "c.example\n")):
            self.list = other
            self.assertEqual(self.check(), 1)

    def test_the_lists_are_those_of_the_apk(self):
        doc = manifest()
        doc["lists"][0]["file"] = "ads-cccccccccccccccc.kfl"
        self.assertEqual(self.check(doc), 1)
        self.assertEqual(self.check({"lists": 3}), 1)

    def test_nothing_else_is_there(self):
        self.write("nota.txt", b"x")
        self.assertEqual(self.check(), 1)

    def test_no_folder(self):
        self.assertEqual(cls.main(["--apk", "/none", "--dir", str(self.dir)], out=lambda _: None), 1)
        self.dir = self.root / "other"
        self.assertEqual(self.check(), 1)


class Release(unittest.TestCase):
    def step(self, job, name):
        return next("\n".join(s) for s in steps(job_block("release.yml", job)) if "- name: " + name in s[0])

    def test_the_rehearsal_takes_them_too_and_the_release_stops_without_them(self):
        made = self.step("build", "licences and sources of the bundled lists")
        self.assertIn("continue-on-error: ${{ steps.plan.outputs.mode != 'release' }}", made)
        self.assertLess(made.index("check_list_sources.py --apk"), made.index("artifact_sum.sh"))
        up = self.step("build", "upload the licences and sources of the bundled lists")
        self.assertIn("if: steps.lists.outcome == 'success'", up)

    def test_they_are_attached(self):
        names = [l.split("name: ", 1)[1] for s in steps(job_block("release.yml", "publish")) for l in s[:1]]
        check = "licences and sources of the lists of the signed APK"
        self.assertLess(names.index("the APK is the one that was signed"), names.index(check))
        self.assertIn('--apk "$RUNNER_TEMP/signed/EgtKorin-$VERSION_NAME.apk"', self.step("publish", check))
        create = self.step("publish", "create release")
        self.assertIn('"$RUNNER_TEMP/lists-legal"/*', create[create.index("gh release create"):])

    def test_a_published_release_has_its_own_sources(self):
        # lists-current takes the source of a withheld kind away: no release of an APK may send there for it.
        publish = "\n".join(l for s in steps(job_block("release.yml", "publish")) for l in s)
        texts = [(ROOT / "android/app/src/main/res" / d / "strings.xml").read_text(encoding="utf-8") for d in ("values", "values-es")]
        self.assertEqual(elsewhere(publish, texts), [])
        link = "https://github.com/o/r/releases/tag/lists-current"
        for bad in (publish.replace("Código fuente correspondiente:", "Fuentes de las listas: %s. Código fuente correspondiente:" % link),
                    publish.replace("          gh release create", "          gh release download lists-current\n          gh release create")):
            self.assertNotEqual(bad, publish)
            self.assertEqual(elsewhere(bad, texts), ["the release depends on lists-current"])
        bad = publish.replace("name: release-lists-legal", "name: other")
        self.assertEqual(elsewhere(bad, texts), ["the sources attached are not those of the build"])
        for n, (said, other) in enumerate((("is attached to the release of this EgtKorin version", "is in lists-current"),
                                           ("se adjunta a la publicación de esta versión de EgtKorin", "está en lists-current"))):
            changed = list(texts)
            changed[n] = texts[n].replace(said, other)
            self.assertNotEqual(changed, texts)
            self.assertEqual(elsewhere(publish, changed), ["the app does not say that the source is with its own release"])

    def test_the_apk_takes_a_copyleft_list_only_while_the_release_attaches_its_source(self):
        # The Licences screen says that the source of such a list is attached: one of the two has to make it true.
        gradle = (ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8")
        publish = "\n".join(l for s in steps(job_block("release.yml", "publish")) for l in s)
        self.assertEqual(problems(publish, gradle), [])
        refuses = gradle.replace(
            'addAll(listOf("--lock"', 'add("--refuse-copyleft")\n                    addAll(listOf("--lock"')
        self.assertNotEqual(refuses, gradle)
        for gone in ('"$RUNNER_TEMP/lists-legal"/*', 'check_list_sources.py --apk "$RUNNER_TEMP/signed/'):
            bad = publish.replace(gone, "")
            self.assertNotEqual(bad, publish)
            self.assertEqual(problems(bad, gradle), ["the APK takes copyleft lists and the release does not attach their sources"])
            self.assertEqual(problems(bad, refuses), [])
            self.assertEqual(problems(bad, refuses.replace('add("--refuse', '// add("--refuse')), problems(bad, gradle))
        self.assertEqual(problems(publish, refuses), ["the APK refuses copyleft lists, which the release could attach: "
                                                      "it cannot be built with the published ones"])


def elsewhere(publish, texts):
    """Why the sources of the lists of a published APK would not be all in its own release: of the publish job of
    release.yml and of the texts of the app, in English and Spanish."""
    out = []
    if "lists-current" in publish:
        out.append("the release depends on lists-current")
    if "name: release-lists-legal\n          path: ${{ runner.temp }}/lists-legal" not in publish:
        out.append("the sources attached are not those of the build")
    said = ("attached to the release of this EgtKorin version", "se adjunta a la publicación de esta versión de EgtKorin")
    for text, words in zip(texts, said):
        line = next(l for l in text.split("\n") if 'name="licenses_list_with_source"' in l)
        if words not in line:
            out.append("the app does not say that the source is with its own release")
    return out


def problems(publish, gradle):
    """Of the text of the publish job of release.yml and of android/app/build.gradle.kts."""
    create = publish[publish.index("gh release create"):]
    attaches = '"$RUNNER_TEMP/lists-legal"/*' in create and 'check_list_sources.py --apk "$RUNNER_TEMP/signed/' in publish
    refuses = any('"--refuse-copyleft"' in l and not l.strip().startswith(("//", "*")) for l in gradle.split("\n"))
    if refuses and attaches:
        return ["the APK refuses copyleft lists, which the release could attach: it cannot be built with the published ones"]
    if not refuses and not attaches:
        return ["the APK takes copyleft lists and the release does not attach their sources"]
    return []


if __name__ == "__main__":
    unittest.main()
