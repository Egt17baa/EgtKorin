#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_dependency_signatures.py. No network: the files and the keys of `verify` are made here with gpg."""
import contextlib
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_dependency_signatures as ds  # noqa: E402

REAL = [(ds.ROOT / p).read_text(encoding="utf-8") for p in (ds.METADATA, ds.ROWS, ds.KEYS)]
ROW = next(l for l in REAL[1].splitlines() if l.startswith("com.google.code.gson:gson:"))
GSON, GSON_KEY, _ = ROW.split(" ")
HAZE = "dev.chrisbanes.haze:haze-android:"


def metadata(components, settings="<verify-metadata>true</verify-metadata><verify-signatures>false</verify-signatures>"):
    out = '<verification-metadata xmlns="%s"><configuration>%s</configuration><components>' % (ds.NS[1:-1], settings)
    for coords, files in components.items():
        out += '<component group="%s" name="%s" version="%s">' % tuple(coords.split(":"))
        out += "".join('<artifact name="%s"><sha256 value="%s"/></artifact>' % f for f in files.items()) + "</component>"
    return out + "</components></verification-metadata>"


def key(fp, groups, **more):
    entry = {"fingerprint": fp, "owner": "x", "groups": groups, "state": "ok", "sources": ["a list"], **more}
    return "[[key]]\n" + "".join("%s = %s\n" % (k, json.dumps(v)) for k, v in entry.items() if v is not None)


def exception(coords, files, **more):
    entry = {"component": coords, "why": "no signature", **more}
    return "[[exception]]\n" + "".join("%s = %s\n" % (k, json.dumps(v)) for k, v in entry.items()) + "[exception.files]\n" \
        + "".join("%s = %s\n" % (json.dumps(n), json.dumps(s)) for n, s in files.items())


class TheRepository(unittest.TestCase):
    """The real files, and one change at a time."""

    def red(self, why, metadata=None, rows=None, keys=None):
        given = [new if new is not None else old for new, old in zip((metadata, rows, keys), REAL)]
        self.assertNotEqual(REAL, given, "the change changes something")
        found = ds.check(*given)
        self.assertTrue(any(why in p for p in found), found[:3])

    def sub(self, n, pattern, new):
        text, times = re.subn(pattern, new, REAL[n], count=1, flags=re.S)
        self.assertEqual(1, times, pattern)
        return text

    def test_every_dependency_is_covered(self):
        self.assertEqual([], ds.check(*REAL))

    def test_a_key_that_is_taken_away(self):
        without = self.sub(2, r'\[\[key\]\]\nfingerprint = "%s".*?\n\n' % GSON_KEY, "")
        self.red("%s is not a key of com.google.code.gson" % GSON_KEY, keys=without)

    def test_a_key_that_is_not_of_that_group(self):
        self.red("is not a key of com.google.code.gson", keys=REAL[2].replace('"com.google.code.gson"', '"com.google.other"'))
        other = next(l.split(" ")[1] for l in REAL[1].splitlines() if l.startswith("androidx."))
        self.red("is not a key of com.google.code.gson", rows=REAL[1].replace(ROW, ROW.replace(GSON_KEY, other)))

    def test_a_key_that_is_revoked_or_of_nobody_known(self):
        for state in ds.NO_ROW:
            self.red("is " + state, keys=self.sub(2, r'(fingerprint = "%s".*?state = )"ok"' % GSON_KEY, r'\1"%s"' % state))

    def test_a_sum_that_changed(self):
        group, name, version = GSON.split(":")
        at = r'(<component group="%s" name="%s" version="%s">.*?<sha256 value=")[0-9a-f]{64}' % (group, name, version)
        self.red(GSON + ": its files or their sums", metadata=self.sub(0, at, r"\g<1>" + "0" * 64))

    def test_a_signature_that_goes_away(self):
        self.red(GSON + ": no signature was checked", rows=REAL[1].replace(ROW + "\n", ""))

    def test_a_new_file_and_a_new_version(self):
        at = '<component group="com.google.code.gson" name="gson" version="%s">' % GSON.split(":")[2]
        new = '<artifact name="new.jar"><sha256 value="%s"/></artifact>' % ("1" * 64)
        self.assertIn(at, REAL[0])
        self.red(GSON + ": its files or their sums", metadata=REAL[0].replace(at, at + new))
        found = at.replace('version="', 'version="9') + new + "</component>"
        self.red("gson:9", metadata=REAL[0].replace(at, found + at))

    def test_a_file_without_signature_out_of_the_list(self):
        for entry in re.findall(r"\[\[exception\]\]\n.*?(?=\n\n|\Z)", REAL[2], re.S):
            self.red("no signature was checked for", keys=REAL[2].replace(entry, ""))

    def test_an_exception_is_of_one_sum_and_one_version(self):
        self.red("no signature was checked for", keys=self.sub(2, r'("interpolator-1.0.0.aar" = ")[0-9a-f]{64}', r"\g<1>" + "0" * 64))
        self.red("an exception for a file that is not pinned", keys=self.sub(2, "haze-android:2", "haze-android:3"))

    def test_an_exception_row_or_key_that_is_left_over(self):
        self.red("an exception for a file", keys=REAL[2] + "\n" + exception("a:b:1", {"b.jar": "1" * 64}))
        gson = exception(GSON, {"gson-%s.jar" % GSON.split(":")[2]: "1" * 64})
        self.red("an exception for a file", keys=REAL[2] + "\n" + gson)
        self.red("a row of", rows=REAL[1] + "a:b:1 %s %s\n" % (GSON_KEY, "1" * 64))
        self.red("nothing of a uses it", keys=REAL[2] + "\n" + key("A" * 40, ["a"]))
        haze = next(l for l in REAL[2].splitlines() if l.startswith('component = "%s' % HAZE)).split('"')[1]
        self.red("and it has a row", rows=REAL[1] + "%s %s %s\n" % (haze, GSON_KEY, "1" * 64))
        self.red("names a key that is not in the list", keys=self.sub(2, r'(why = [^\n]*\nkey = ")[0-9A-F]{40}', r"\1" + "A" * 40))

    def test_a_marker_says_what_it_points_to(self):
        self.red("must say which component", keys=self.sub(2, r"points_to = [^\n]*\n", ""))
        self.red("must say which component", keys=self.sub(2, r'(points_to = "[^"]*)"', r'\1-other"'))

    def test_a_setting_or_an_entry_that_lets_a_file_in_without_its_sum(self):
        end = "</configuration>"
        for setting in ('<trusted-artifacts><trust group="a"/></trusted-artifacts>', '<ignored-keys/>', "<trusted-keys/>",
                        "<verify-metadata>true</verify-metadata>"):
            self.red("is not allowed", metadata=REAL[0].replace(end, setting + end))
        on = "<verify-metadata>true</verify-metadata>"
        self.red("verify-metadata must be true", metadata=REAL[0].replace(on, on.replace("true", "false")))
        self.red("verify-metadata must be true", metadata=REAL[0].replace(on, ""))
        one = r"<sha256 value=\"([0-9a-f]{64})\"[^>]*/>"
        for new in ("", r'<sha1 value="\1"/>', r'<sha256 value="\1"/><pgp value="A"/>', r'<sha256 value="\1"/><sha256 value="\1"/>',
                    r'<sha256 value="\1"><also-trust value="\1"/></sha256>', r'<sha256 value="1"/>'):
            self.red("must have one SHA-256", metadata=self.sub(0, one, new))

    def test_what_cannot_be_read_is_red(self):
        row = ROW + "\n"
        for n, texts in enumerate((("", "x", "<a/>", REAL[0][:-40], metadata({}), metadata({"a:b:1": {}}),
                                    metadata({"a:b:1": {"../x": "1" * 64}})),
                                   (row + row, ROW + " x", ROW[:-1], ROW.lower(), "\0"),
                                   ("", "x", "key = 1\nexception = 2", "key = [1]\nexception = []", "[[key]]\n",
                                    REAL[2] + key(GSON_KEY, ["a"]), REAL[2].replace('state = "ok"', 'state = "fine"', 1),
                                    REAL[2] + key("A" * 40, []), REAL[2] + key("A" * 40, ["a"], sources=[]),
                                    REAL[2] + key("A" * 40, ["a"], sources=None), REAL[2] + key("A" * 40, ["a"], trust=True),
                                    REAL[2] + exception("a:b:1", {}), REAL[2] + exception("a:b:1", {"b": "1"}),
                                    REAL[2] + exception("a:b:1", {"b": "1" * 64}, why=" "),
                                    REAL[2] + exception("a:b:1", {"b": "1" * 64}, all=True)))):
            for text in texts:
                given = list(REAL)
                given[n] = text
                self.assertNotEqual([], ds.check(*given), text[:80])

    def test_a_weak_signature_is_only_for_the_components_written_by_name(self):
        name = next(iter(ds.read_keys(REAL[2])[2]))
        self.red("is in the list of old signatures, and has no row", rows=self.sub(1, r"(?m)^%s .*\n" % re.escape(name), ""))
        self.red("cannot be read", keys=REAL[2].replace("sha1 = [", "sha1 = [1, "))

    def test_what_is_new_is_said(self):
        self.assertEqual([], ds.news(REAL[2], REAL[2]))
        new = REAL[2].replace("sha1 = [", 'sha1 = ["a:b:1", ') + "\n" + key("A" * 40, ["a"]) + exception("a:b:1", {"b.jar": "1" * 64})
        said = "\n".join(ds.news(REAL[2], new))
        self.assertEqual(3, len(ds.news(REAL[2], new)), said)
        for part in ("A" * 40, "a:b:1", "b.jar", "no signature", "SHA-1"):
            self.assertIn(part, said)
        # A key for one more group, or that stops being revoked, and an exception with another sum are new too.
        for more in (REAL[2].replace('"com.google.code.gson"', '"com.google.code.gson", "com.other"'),
                     REAL[2].replace('state = "revoked"', 'state = "ok"'),
                     self.sub(2, r'("interpolator-1.0.0.aar" = ")[0-9a-f]{64}', r"\g<1>" + "0" * 64)):
            self.assertNotEqual(REAL[2], more)
            self.assertEqual(1, len(ds.news(REAL[2], more)))
        self.assertEqual(85 + 43 + 24, len(ds.news("key = []\nexception = []\n", REAL[2])))
        for bad in ("x", ""):
            self.assertRaises(ds.Bad, ds.news, bad, REAL[2])

    def test_the_command(self):
        with tempfile.TemporaryDirectory() as d:
            def run(*args):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    return ds.main(list(args), fetch=mock.Mock(side_effect=AssertionError("network"))), out.getvalue()

            self.assertEqual(0, run("check")[0])
            code, said = run("verify")
            self.assertEqual(0, code, said)
            self.assertIn("to verify: 0 of", said)
            old = Path(d) / "old"
            old.write_text("key = []\nexception = []\n", encoding="utf-8")
            code, said = run("news", "--old-keys", str(old))
            self.assertEqual((0, True), (code, GSON_KEY in said))
            self.assertEqual((0, True), (run("news", "--old-keys", str(ds.ROOT / ds.KEYS))[0], "nothing new" in run(
                "news", "--old-keys", str(ds.ROOT / ds.KEYS))[1]))
            old.write_text("x", encoding="utf-8")
            self.assertEqual(1, run("news", "--old-keys", str(old))[0])
            self.assertEqual(1, run("news")[0])
            self.assertEqual(1, run("check", "--rows", d + "/none")[0])
            (Path(d) / "bytes").write_bytes(b"\xff")
            self.assertEqual(1, run("check", "--keys", d + "/bytes")[0])


GROUP = "org.example"
LIB = GROUP + ":lib:1.0"
FOLDER = "org/example/lib/1.0/"


class Verify(unittest.TestCase):
    """Real signatures of throwaway keys."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="ds")
        cls.addClassCleanup(tmp.cleanup)
        cls.home = tmp.name
        cls.addClassCleanup(subprocess.run, ["gpgconf", "--homedir", cls.home, "--kill", "all"])
        now = int(time.time())
        cls.old = now - 20 * 86400
        cls.fp = {}
        for name, at, lasts in (("good", now - 100, "0"), ("other", now - 100, "0"), ("short", cls.old, "10d")):
            cls.gpg("--faked-system-time", str(at), "--passphrase", "", "--pinentry-mode", "loopback", "--quick-gen-key", name,
                    "ed25519", "sign", lasts)
            listed = cls.gpg("--with-colons", "--list-keys", name).decode()
            cls.fp[name] = re.search(r"^fpr:+([0-9A-F]{40}):", listed, re.M)[1]
        cls.block = {fp: cls.gpg("--armor", "--export", fp) for fp in cls.fp.values()}
        revoked = Path(cls.home) / "openpgp-revocs.d" / (cls.fp["good"] + ".rev")
        cls.revocation = revoked.read_bytes().replace(b":-----BEGIN", b"-----BEGIN")

    @classmethod
    def gpg(cls, *args, data=None):
        done = subprocess.run(["gpg", "--homedir", cls.home, "--batch", "--quiet", *args], input=data, capture_output=True)
        if done.returncode:
            raise AssertionError(done.stderr.decode())
        return done.stdout

    def sign(self, data, who="good", at=None):
        when = ("--faked-system-time", "%d!" % at) if at else ()
        return self.gpg(*when, "--passphrase", "", "--pinentry-mode", "loopback", "--local-user", self.fp[who], "--armor",
                        "--detach-sign", data=data)

    def setUp(self):
        self.files = {"lib-1.0.jar": b"code", "lib-1.0.pom": b"pom"}
        self.pins = {n: hashlib.sha256(b).hexdigest() for n, b in self.files.items()}
        self.served = {}
        for name, data in self.files.items():
            self.serve(name, data, self.sign(data))
        for fp, block in self.block.items():
            self.served[ds.KEY_SERVERS[0] + fp] = block
        self.keys = key(self.fp["good"], [GROUP])
        self.exceptions = "exception = []\n"
        self.asked = []

    def serve(self, name, data, signature=None, repository=ds.CENTRAL):
        self.served[repository + FOLDER + name] = data
        self.served[repository + FOLDER + name + ".asc"] = signature

    def fetch(self, url):
        self.asked.append(url)
        answer = self.served.get(url)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def verify(self, rows="", again=(), others=None):
        self.texts = [metadata({LIB: self.pins, **(others or {})}), rows, self.exceptions + self.keys]
        table, problems = ds.verify(*self.texts, again=again, fetch=self.fetch, say=lambda s: None)
        self.texts[1] = table
        return problems

    def red(self, why, **more):
        problems = self.verify(**more)
        self.assertEqual(1, len(problems), problems)
        self.assertIn(why, problems[0])
        self.assertNotIn(LIB, self.texts[1])
        self.assertNotEqual([], ds.check(*self.texts))

    def test_a_good_signature_gives_a_row_that_passes_the_check(self):
        self.assertEqual([], self.verify())
        self.assertEqual([], ds.check(*self.texts))
        self.assertIn("%s %s " % (LIB, self.fp["good"]), self.texts[1])
        self.assertIn(ds.KEY_SERVERS[1] + self.fp["good"], self.asked, "both servers: one may know that it is revoked")
        self.asked.clear()
        self.assertEqual([], self.verify(rows=self.texts[1]))
        self.assertEqual([], self.asked, "nothing changed, nothing is asked")
        self.assertEqual([], self.verify(rows=self.texts[1], again=[LIB]))
        self.assertNotEqual([], self.asked)
        self.assertEqual(1, len(self.verify(rows=self.texts[1], again=["a:b:1"])))

    def test_another_key_than_those_of_its_group(self):
        self.keys = key(self.fp["other"], [GROUP])
        self.red("signed by %s, which is not a key of its group" % self.fp["good"][-16:])
        # Known, but for another group: the same key in the list does not make it good here.
        self.keys += key(self.fp["good"], ["org.another"])
        self.red("is not a key of its group")
        self.keys = key(self.fp["good"], ["org.another"])
        self.red("is not a key of its group")

    def test_the_keys_of_another_component_do_not_help(self):
        other = {"org.other:a:1": {"a.jar": self.pins["lib-1.0.jar"]}}
        for name in ("", ".asc"):
            self.served[ds.CENTRAL + "org/other/a/1/a.jar" + name] = self.served[ds.CENTRAL + FOLDER + "lib-1.0.jar" + name]
        self.keys += key(self.fp["other"], ["org.other"])
        problems = self.verify(others=other)
        self.assertEqual(1, len(problems), problems)
        self.assertIn("signed by %s, which is not a key of its group" % self.fp["good"], problems[0])
        self.assertIn(LIB, self.texts[1])
        self.assertNotIn("org.other", self.texts[1])

    def test_two_keys_in_one_component(self):
        self.keys += key(self.fp["other"], [GROUP])
        self.serve("lib-1.0.pom", b"pom", self.sign(b"pom", "other"))
        self.red("more than one key")

    def test_a_sum_that_changed_with_a_good_signature(self):
        self.serve("lib-1.0.jar", b"other", self.sign(b"other"))
        self.red("no repository has lib-1.0.jar with the pinned sum")

    def test_a_signature_of_another_file_or_no_signature(self):
        self.serve("lib-1.0.jar", b"code", self.sign(b"other"))
        self.red("its signature is not good (NEWSIG BADSIG)")
        self.serve("lib-1.0.jar", b"code", b"not a signature")
        self.red("its signature is not good")
        self.serve("lib-1.0.jar", b"code", self.sign(b"code") + self.sign(b"code"))
        self.red("its signature is not good")
        self.serve("lib-1.0.jar", b"code", None)
        self.red("lib-1.0.jar has no signature")

    def test_a_signature_from_another_repository_is_of_its_own_file(self):
        self.serve("lib-1.0.pom", b"another pom", self.sign(b"another pom"))
        self.serve("lib-1.0.pom", b"pom", None, ds.PORTAL)
        self.red("lib-1.0.pom has no signature")
        self.serve("lib-1.0.pom", b"pom", self.sign(b"pom"), ds.PORTAL)
        self.assertEqual([], self.verify())

    def test_an_expired_key_is_good_only_for_what_it_signed_before(self):
        self.keys = key(self.fp["short"], [GROUP], state="expired")
        for name, data in self.files.items():
            self.serve(name, data, self.sign(data, "short", self.old + 86400))
        self.assertEqual([], self.verify())
        late = self.gpg("--faked-system-time", "%d!" % (self.old + 2 * 86400), "--passphrase", "", "--pinentry-mode", "loopback",
                        "--quick-set-expire", self.fp["short"], "15d") or self.sign(b"code", "short", self.old + 12 * 86400)
        self.serve("lib-1.0.jar", b"code", late)
        self.red("after that key expired")

    def resign(self, *options, at=None):
        when = ("--faked-system-time", "%d!" % at) if at else ()
        for name, data in self.files.items():
            self.serve(name, data, self.gpg(*when, *options, "--passphrase", "", "--pinentry-mode", "loopback", "--local-user",
                                            self.fp["good"], "--detach-sign", data=data))

    def test_a_weak_digest_is_good_only_for_the_components_written_by_name(self):
        self.resign("--digest-algo", "SHA1", "--allow-weak-digest-algos")
        self.red("SHA-1")
        self.exceptions = 'sha1 = ["%s"]\n' % LIB + self.exceptions
        self.assertEqual([], self.verify())

    def test_a_signature_of_text_or_from_the_future(self):
        self.resign("--textmode")
        self.red("not of the exact bytes")
        self.resign(at=int(time.time()) + 3 * 86400)
        self.red("in the future")

    def test_a_row_of_the_base_that_is_no_longer_good_is_looked_at_again(self):
        self.assertEqual([], self.verify())
        good = self.texts[1]
        for base in (good.replace(self.fp["good"], self.fp["other"]), good + "org.gone:a:1 %s %s\n" % (self.fp["good"], "1" * 64),
                     good.replace(good.split()[-1], "1" * 64)):
            self.assertEqual([], self.verify(rows=base))
            self.assertEqual(good, self.texts[1])
        # Now it is an exception: its row goes.
        self.exceptions, self.keys = "key = []\n", exception(LIB, self.pins)
        self.assertEqual([], self.verify(rows=good))
        self.assertEqual(ds.HEADER, self.texts[1])

    def test_a_revoked_key(self):
        self.served[ds.KEY_SERVERS[1] + self.fp["good"]] = self.revocation
        self.red("its signature is not good (NEWSIG REVKEYSIG")
        self.served.pop(ds.KEY_SERVERS[1] + self.fp["good"])
        self.keys = key(self.fp["good"], [GROUP], state="revoked")
        self.asked.clear()
        self.red("is not a key of its group")
        self.assertFalse([u for u in self.asked if u.startswith(ds.KEY_SERVERS)], "it is not even asked for")

    def test_a_module_may_call_a_file_by_another_name(self):
        module = json.dumps({"variants": [{"files": [{"name": "lib.aar", "url": "lib-release-1.0.aar"}]}]}).encode()
        self.pins = {n: hashlib.sha256(b).hexdigest() for n, b in (("lib.aar", b"code"), ("lib-1.0.module", module))}
        self.serve("lib-1.0.module", module, self.sign(module))
        self.serve("lib-release-1.0.aar", b"code", self.sign(b"code"))
        self.assertEqual([], self.verify())
        module = module.replace(b"lib-release", b"../2.0/lib-release")
        self.pins["lib-1.0.module"] = hashlib.sha256(module).hexdigest()
        self.serve("lib-1.0.module", module, self.sign(module))
        self.red("no repository has")
        for name in ("", ".asc"):
            self.served[ds.CENTRAL + "org/example/lib/2.0/lib-release-1.0.aar" + name] = self.served.pop(
                ds.CENTRAL + FOLDER + "lib-release-1.0.aar" + name)
        self.assertEqual([], self.verify())
        for bad in (b"x", b"[]", b'{"variants": [1]}', b'{"variants": [{"files": [{"name": "a", "url": "../../a/b"}]}]}'):
            self.assertEqual({}, ds.real_names(bad))

    def test_an_excepted_file_is_not_asked_for(self):
        self.exceptions = ""
        self.keys += exception(LIB, {"lib-1.0.pom": self.pins["lib-1.0.pom"]})
        self.assertEqual([], self.verify())
        self.assertEqual([], ds.check(*self.texts))
        self.assertFalse([u for u in self.asked if ".pom" in u])

    def test_the_first_refusal_ends_the_run(self):
        self.pins = {**self.pins, "lib-1.0.zip": "1" * 64}
        self.served[ds.CENTRAL + FOLDER + "lib-1.0.jar"] = ds.Stop("refused")
        problems = self.verify(others={"org.other:a:1": {"a.jar": "1" * 64}})
        self.assertEqual(1, len(problems), problems)
        self.assertIn("refused", problems[0])
        self.assertEqual(ds.CENTRAL + FOLDER + "lib-1.0.jar", self.asked[-1])

    def test_write_only_when_everything_passed(self):
        with tempfile.TemporaryDirectory() as d:
            paths = [Path(d) / n for n in ("m", "r", "k")]

            def run(*more, others=None):
                for p, text in zip(paths, (metadata({LIB: self.pins, **(others or {})}), "", self.exceptions + self.keys)):
                    p.write_text(text, encoding="utf-8")
                args = ["verify", "--metadata", str(paths[0]), "--rows", str(paths[1]), "--keys", str(paths[2]), *more]
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return ds.main(args, fetch=self.fetch), LIB in paths[1].read_text(encoding="utf-8")

            self.assertEqual((0, False), run())
            self.assertEqual((0, True), run("--write"))
            self.assertEqual((1, False), run("--write", others={"org.other:a:1": {"a.jar": "1" * 64}}))


class Download(unittest.TestCase):
    def ask(self, *answers):
        """(what download gives, how many times it asked)"""
        with mock.patch.object(ds.urllib.request, "urlopen", side_effect=answers) as opened, \
                mock.patch.object(ds.time, "sleep"):
            try:
                return ds.download("https://host.test/a"), opened.call_count
            except ds.Stop:
                return "stop", opened.call_count

    @staticmethod
    def error(code):
        return urllib.error.HTTPError("https://host.test/a", code, "", {}, None)

    def test_only_a_404_says_that_there_is_none(self):
        self.assertEqual((None, 1), self.ask(self.error(404)))
        for code in (401, 403, 410, 429):
            self.assertEqual(("stop", 1), self.ask(self.error(code)), code)
        self.assertEqual(("stop", ds.TRIES), self.ask(*[self.error(503)] * ds.TRIES))
        self.assertEqual(("stop", ds.TRIES), self.ask(*[TimeoutError()] * ds.TRIES))
        self.assertEqual((b"x", 2), self.ask(self.error(503), io.BytesIO(b"x")))
        with mock.patch.object(ds, "MAX_BYTES", 1):
            self.assertEqual(("stop", 1), self.ask(io.BytesIO(b"xx")))


if __name__ == "__main__":
    unittest.main()
