#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests of scripts/fp_triage.py and .github/workflows/fp-triage.yml (Plan 5c Task FP-5b; counsel's round 3).
Standard library only; nothing here talks to the network."""
import contextlib
import datetime
import hashlib
import http.server
import io
import json
import re
import struct
import sys
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fp_triage as fp  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "fp-triage.yml"
# SHA-256 of counsel's nine texts and the closing of T9 (round 3 of C0.2, §4.3; the opinion is not published,
# docs/legal/fuentes-de-datos.md §10.7), with the formal route written in: Spanish, one space, English, every run of
# whitespace collapsed to one space. Only counsel changes a text, and its hash with it.
ROUND3_TEXTS_SHA256 = {
    "malformed": "aa6a888bcde76008f246741c9a9908241ff100ad7657e7c58bfa98ed7b4195f1",
    "duplicate": "6578aa3825f0e7faa8a5a91042c9b320c8f65f440860e3282067405080f891c5",
    "over_limit": "9d3c60398419b39f31dbbc1d792fd55aa7a2fcc0ddb88454e4578aaa7e6938e1",
    "add_request": "105d48119bf07a4a382fd2db74e0d29a7e77922c44f6b38fd2c408477702cddb",
    "not_listed": "b85cf2f73b947411f719c98830063f72d2fdd11495bd62219a4ea09791fde1d9",
    "listed_facts": "f5768fbbd75d80041615ba9336ac4421aaef6d0038f7d02482fe84ec60dea830",
    "left_lists": "7206a61b724d479047513b6cad68f2e0d595d62ae46abd650a3513072381eae8",
    "still_listed_closed": "0b434caba9f7e0c1d61be3d4e2fd676ca024c4acdf099d10a27279b1bf1f5a7a",
    "lists_unreadable": "dfd6a111be9963ed8731ef5ecdc1a1abedf283e8217846c95f9f08caebe6ad04",
    "lists_unreadable_closed": "bb13acc720b1819bc09c9b633520147f3462ef0481c77eb085165a0e169b74b0",
}
MULTI = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-textos-t6m-t8m.md"
INCONCLUSIVE = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-textos-t9b-t5p.md"
UNCHECKED = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-r2-sin-comprobar.md"
VECTORS = Path(__file__).resolve().parent / "testdata" / "kfl2_lookup.tsv"
NOW = datetime.datetime(2026, 12, 20, 6, 0, tzinfo=datetime.timezone.utc)
KEY = bytes(range(16))
SOURCE = "CERT Polska Warning List (NASK-PIB)"
VIAS = {SOURCE: "https://cert.pl/en/warning-list/"}
REMOVE = "Que se quite de las listas / Remove it from the lists"
ADD = "Que se añada a las listas / Add it to the lists"
TICK = ("- [X] Entiendo que este aviso es público, que la respuesta es automática y que un aviso no retira por sí solo "
        "ningún dominio / I understand that this report is public, that the reply is automatic and that a report "
        "alone never removes a domain")


def kfl(entries, key=KEY):
    """A KFL2 set of [(name, suffix)] (docs/formats.md), for the tests."""
    values = sorted({(fp.siphash24(key, n.encode()) & ~1 & (2 ** 64 - 1)) | (1 if s else 0) for n, s in entries})
    labels = max((n.count(".") + 1 for n, _ in entries), default=0)
    return (b"KFL2" + struct.pack("<HHI", 2, 0, len(values)) + key + bytes([labels]) + bytes(7)
            + b"".join(struct.pack("<Q", v) for v in values))


def body(domain="ejemplo.com", ask=REMOVE, where="Bloqueado por el filtro / Blocked by the filter", tick=TICK):
    return ("### Dominio / Domain\n\n%s\n\n### ¿Dónde lo ves? / Where do you see it?\n\n%s\n\n"
            "### ¿Qué pides? / What are you asking for?\n\n%s\n\n### Entiendo / I understand\n\n%s\n"
            % (domain, where, ask, tick))


def event(text, number=7, author="alguien", created=NOW):
    return {"action": "opened", "issue": {"number": number, "title": "x", "body": text, "user": {"login": author},
                                          "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ")}}


def release_dir(lists=None, generated="2026-12-19T04:41:00Z", counts=None, manifest_extra=None, tamper=None,
                sources=None):
    """A temporary release directory: manifest.json, the lists and source-counts.json. `sources`: {kind: [(name,
    url)]} for the kinds that do not have the one CERT Polska source."""
    d = Path(tempfile.mkdtemp())
    lists = {"phishing": [("listado.test", False), ("padre.test", True)]} if lists is None else lists
    rows = []
    for kind, entries in lists.items():
        data = entries if isinstance(entries, bytes) else kfl(entries)
        name = "%s.kfl" % kind
        (d / name).write_bytes(data)
        rows.append({"id": kind, "kind": kind, "file": name, "sha256": hashlib.sha256(data).hexdigest(),
                     "size": len(data),
                     "sources": [{"name": n, "url": u, "license": "x"}
                                 for n, u in (sources or {}).get(kind, [(SOURCE, "https://hole.cert.pl/x")])]})
    manifest = {"format": 1, "generated_at": generated, "lists": rows}
    manifest.update(manifest_extra or {})
    (d / "manifest.json").write_text(json.dumps(manifest))
    counts = {"version": 1, "sources": {}, "retirada_relisted": 0, "retirada_lines": 0,
              "retirada_relisted_since": None} if counts is None else counts
    if counts != "missing":
        (d / "source-counts.json").write_text(json.dumps(counts))
    if tamper:
        tamper(d)
    return d


def release(**kw):
    return fp.read_release(release_dir(**kw))


def report(name="listado.test", ask="remove", author="alguien", number=7, created=NOW):
    return fp.Report(number=number, author=author, created_at=created, name=name, ask=ask)


def state_of(action):
    return fp.read_marker(action.comment)


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeApi(fp.Api):
    """GitHub's REST API in memory: issues, comments, labels, locks. `fail`: (method, path prefix) that raise."""

    def __init__(self, fail=(), refuse_locked=False):
        self.issues, self.notes = {}, {}
        self.fail = list(fail)
        self.refuse_locked = refuse_locked  # amendment 73's default: no comment on a locked issue
        self.log = []
        self.errors = []  # each HTTPError raised, held so only an explicit close counts

    def refuse(self, path, reason):
        """A 403 with a body, as GitHub sends it: a response the caller must close."""
        e = urllib.error.HTTPError(path, 403, reason, {}, io.BytesIO(b'{"message": "%s"}' % reason.encode()))
        self.errors.append(e)
        return e

    def issue(self, number, text, author="alguien", created=NOW - datetime.timedelta(hours=2), state="open",
              labels=(), title="x"):
        self.issues[number] = {"number": number, "title": title, "body": text, "user": {"login": author},
                               "created_at": stamp(created), "state": state, "locked": False,
                               "labels": [{"name": n} for n in labels]}
        self.notes[number] = []
        return self

    def note(self, number, text, author=fp.BOT, created=NOW - datetime.timedelta(hours=1)):
        self.notes[number].append({"user": {"login": author}, "body": text, "created_at": stamp(created)})
        return self

    def bot_issues(self):
        return [i["number"] for i in self.issues.values() if i["user"]["login"] == fp.BOT]

    def call(self, method, path, payload=None):
        self.log.append((method, path, payload))
        for m, prefix in self.fail:
            if method == m and path.startswith(prefix):
                raise self.refuse(path, "refused")
        url = urllib.parse.urlsplit(path)
        q = dict(urllib.parse.parse_qsl(url.query))
        parts = [p for p in url.path.split("/") if p]
        if parts == ["issues"] and method == "GET":
            if q.get("page", "1") != "1":
                return []
            out = []
            for i in sorted(self.issues.values(), key=lambda i: -i["number"]):
                if q.get("state", "open") not in ("all", i["state"]):
                    continue
                if "creator" in q and i["user"]["login"] != q["creator"]:
                    continue
                if "labels" in q and q["labels"] not in [x["name"] for x in i["labels"]]:
                    continue
                out.append(i)
            return out
        if parts == ["issues"] and method == "POST":
            n = max(self.issues, default=0) + 1
            self.issue(n, payload.get("body"), author=fp.BOT, created=NOW, title=payload["title"])
            return {"number": n}
        n = int(parts[1])
        rest = parts[2:]
        if rest == ["comments"] and method == "GET":
            return [] if q.get("page", "1") != "1" else list(self.notes[n])
        if rest == ["comments"] and method == "POST":
            if self.refuse_locked and self.issues[n]["locked"]:
                raise self.refuse(path, "locked")
            self.note(n, payload["body"], created=NOW)
            return {}
        if rest == [] and method == "PATCH":
            self.issues[n].update(payload)
            return {}
        if rest == ["lock"]:
            self.issues[n]["locked"] = True
            return None
        if rest == ["labels"] and method == "POST":
            self.issues[n]["labels"] += [{"name": x} for x in payload["labels"]]
            return {}
        if rest[:1] == ["labels"] and method == "DELETE":
            self.issues[n]["labels"] = [x for x in self.issues[n]["labels"] if x["name"] != rest[1]]
            return None
        raise AssertionError((method, path))


class Vectors(unittest.TestCase):
    def test_kfl_contains_agrees_with_korin_cli_vectors(self):
        sets, rows = {}, 0
        for line in VECTORS.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            f = line.split("\t")
            if f[0] == "kfl":
                sets[f[1]] = bytes.fromhex(f[2])
                continue
            data, name = sets[f[1]], f[2]
            self.assertEqual(fp.kfl_contains(data, name), f[3] != "0", line)
            self.assertEqual(fp.kfl_parent_any(data, name) is not None, f[4] != "0", line)
            self.assertEqual(fp.kfl_exact_entry(data, name), f[5] == "true", line)
            rows += 1
        self.assertGreater(rows, 40)

    def test_siphash_reference_vector(self):
        # SipHash-2-4 paper, appendix A: key 00..0f, message 00..0e.
        self.assertEqual(fp.siphash24(KEY, bytes(range(15))), 0xa129ca6149be45e5)


class Parse(unittest.TestCase):
    def test_form_report_is_read(self):
        r = fp.parse_report(event(body("Ejemplo.COM.")))
        self.assertEqual((r.number, r.author, r.name, r.ask), (7, "alguien", "ejemplo.com", "remove"))

    def test_issue_without_the_form_is_ignored(self):
        self.assertIs(fp.parse_report(event("### Fuente\n\nalgo")), fp.IGNORE)
        self.assertIs(fp.parse_report(event(None)), fp.IGNORE)

    def test_shell_characters_in_report_are_inert(self):
        for bad in ("$(id).com", "`id`.com", "a.com; rm -rf /", "a.com\"", "a'.com", "a.com\nb.com", "a.com|x"):
            r = fp.parse_report(event(body(bad)))
            self.assertIsInstance(r, fp.Refusal, bad)
            a = fp.triage(r, release(), VIAS, [], NOW)
            for piece in ("$(", "`id`", "rm -rf", "|", "a'.com"):
                self.assertNotIn(piece, a.comment + a.title, bad)
            self.assertTrue(a.close)
        r = fp.parse_report(event(body("ok.test", where="$(id) \"; `x`")))
        self.assertIsInstance(r, fp.Refusal)

    def test_one_mib_body_is_refused_as_malformed(self):
        r = fp.parse_report(event(body("ejemplo.com") + "x" * (1 << 20)))
        self.assertIsInstance(r, fp.Refusal)
        self.assertEqual(fp.triage(r, release(), VIAS, [], NOW).text_id, "malformed")

    def test_missing_tick_or_unknown_option_is_malformed(self):
        self.assertIsInstance(fp.parse_report(event(body(tick="- [ ] Entiendo"))), fp.Refusal)
        self.assertIsInstance(fp.parse_report(event(body(ask="Otra cosa"))), fp.Refusal)
        self.assertIsInstance(fp.parse_report(event(body("_No response_"))), fp.Refusal)

    def test_homoglyph_name_is_normalised(self):
        self.assertEqual(fp.normalise("pаypal.com"), "xn--pypal-4ve.com")  # Cyrillic а
        self.assertEqual(fp.normalise("ＥＪＥＭＰＬＯ.com"), "ejemplo.com")
        self.assertEqual(fp.normalise("Sub.Ejemplo.com."), "sub.ejemplo.com")
        for bad in ("com", "https://a.com", "a.com/x", "a..com", "1.2.3.4", "", "a" * 64 + ".com", "a b.com",
                    "user@a.com", "a.com:80", "-" * 300):
            self.assertIsNone(fp.normalise(bad), bad)


class Minor(unittest.TestCase):
    """Review FP-5ab, minor findings."""

    def test_marker_survives_angle_brackets_in_a_source(self):
        rel = release(sources={"phishing": [("Fuente <x> -->", "https://hole.cert.pl/x")]})
        a = fp.triage(report(), rel, {}, [], NOW)
        first = a.comment.splitlines()[0]
        self.assertNotIn("<x>", first)
        self.assertEqual(first.count("-->"), 1)
        self.assertEqual(state_of(a)["pairs"][0][2], [["Fuente <x> -->", "https://hole.cert.pl/"]])

    def test_exact_parent_entry_gets_the_parents_facts(self):
        rel = release(lists={"phishing": [("exacto.test", False)]})
        a = fp.triage(report("x.exacto.test"), rel, VIAS, [], NOW)
        self.assertEqual(a.text_id, "listed_facts")
        self.assertIn("`exacto.test` figura en la lista de phishing", a.comment)

    def test_idna_deviation_characters_are_malformed(self):
        for name in ("faß.de", "ας.gr", "a\u200db.com", "a\u200cb.com"):
            self.assertIsNone(fp.normalise(name), name)

    def test_manifest_from_the_far_future_is_unreadable(self):
        rel = fp.read_release(release_dir(generated="2026-12-23T07:00:00Z"), now=NOW)
        self.assertIsInstance(rel, fp.Unreadable)
        self.assertIsInstance(fp.read_release(release_dir(generated="2026-12-21T07:00:00Z"), now=NOW), fp.Release)

    def test_a_publication_older_than_the_record_never_gives_left_lists(self):
        a = fp.triage(report(), release(), VIAS, [], NOW)
        older = release(lists={"phishing": [("otro.test", False)]}, generated="2026-12-10T04:41:00Z")
        issue, comments = {"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}]
        self.assertIsNone(fp.daily_look(issue, comments, older, VIAS, NOW + datetime.timedelta(days=3)))

    def test_lists_are_parsed_once_when_read(self):
        rel = release()
        calls = []
        real = fp._kfl
        fp._kfl = lambda data: calls.append(1) or real(data)
        try:
            for _ in range(5):
                fp.lookup(rel, "x.padre.test", VIAS)
        finally:
            fp._kfl = real
        self.assertEqual(calls, [])

    def test_workflow_says_why_there_is_no_concurrency(self):
        t = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("concurrency:", t)
        self.assertIn("No concurrency group", t)


class Triage(unittest.TestCase):
    def test_add_request_is_closed_with_fixed_text(self):
        a = fp.triage(report(ask="add"), release(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "add_request")
        self.assertTrue(a.close and a.lock)
        self.assertIn("EgtKorin no añade dominios a sus listas por avisos", a.comment)

    def test_name_not_in_lists_is_closed_at_once(self):
        a = fp.triage(report("otro.test"), release(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "not_listed")
        self.assertTrue(a.close and a.lock)
        self.assertIn("`otro.test` no figura en las listas publicadas por EgtKorin el 2026-12-19", a.comment)

    def test_listed_parent_gets_the_parents_facts(self):
        a = fp.triage(report("x.padre.test"), release(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "listed_facts")
        self.assertIn("`padre.test` figura en la lista de phishing", a.comment)

    def test_the_www_pair_of_a_danger_entry_gets_the_facts_of_the_listed_name(self):
        # The app blocks both: «no figura» would be a false answer in public. The text names the entry.
        for kind, title in (("phishing", "phishing"), ("malware", "malware")):
            for listed, asked in (("www.sitio.test", "sitio.test"), ("sitio.test", "www.sitio.test")):
                for suffix in (False, True):
                    rel = release(lists={kind: [(listed, suffix)]})
                    a = fp.triage(report(asked), rel, VIAS, [], NOW)
                    self.assertEqual((a.text_id, a.close), ("listed_facts", False), (kind, listed))
                    self.assertIn("`%s` figura en la lista de %s" % (listed, title), a.comment)
                    self.assertNotIn("`%s` figura" % asked, a.comment)
                    self.assertEqual(state_of(a)["name"], asked)
                    # The daily look asks the same, and the pair that leaves the list leaves it for both.
                    look = ({"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}])
                    self.assertIsNone(fp.daily_look(*look, rel, VIAS, NOW))
                    gone = release(lists={kind: [("otro.test", False)]}, generated="2026-12-22T04:41:00Z")
                    self.assertEqual(fp.daily_look(*look, gone, VIAS, NOW).text_id, "left_lists")

    def test_the_www_pair_is_named_before_a_listed_parent(self):
        rel = release(lists={"phishing": [("www.a.sitio.test", False), ("sitio.test", False)]})
        self.assertIn("`www.a.sitio.test` figura", fp.triage(report("a.sitio.test"), rel, VIAS, [], NOW).comment)

    def test_only_one_www_and_only_the_danger_lists_have_a_pair(self):
        rel = release(lists={"phishing": [("www.sitio.test", False), ("www.www.doble.test", False),
                                          ("www.com", False)]})
        for name in ("mail.sitio.test", "doble.test", "www.doble.test"):
            self.assertEqual(fp.triage(report(name), rel, VIAS, [], NOW).text_id, "not_listed", name)
        for kind in ("ads", "trackers"):
            rel = release(lists={kind: [("www.sitio.test", False)]})
            self.assertEqual(fp.triage(report("sitio.test"), rel, VIAS, [], NOW).text_id, "not_listed", kind)
            self.assertEqual(fp.triage(report("www.sitio.test"), rel, VIAS, [], NOW).text_id, "listed_facts", kind)

    def test_a_withdrawn_or_never_blocked_name_is_not_listed_nor_is_its_www_pair(self):
        # The build takes out both names of the pair, so the publication has neither.
        for name in ("empresa.test", "www.empresa.test"):
            a = fp.triage(report(name), release(), VIAS, [], NOW)
            self.assertEqual(a.text_id, "not_listed")
            self.assertIn("`%s` no figura" % name, a.comment)

    def test_listed_name_gets_facts_and_daily_look_for_14_days(self):
        a = fp.triage(report(), release(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "listed_facts")
        self.assertFalse(a.close)
        self.assertIn("**%s**" % SOURCE, a.comment)
        self.assertIn(VIAS[SOURCE], a.comment)
        self.assertIn("«Permitir este dominio»", a.comment)
        comments = [{"author": fp.BOT, "body": a.comment}]
        issue = {"number": 7, "created_at": NOW}
        for day in range(1, fp.LOOK_DAYS):
            self.assertIsNone(fp.daily_look(issue, comments, release(), VIAS, NOW + datetime.timedelta(days=day)))
        end = fp.daily_look(issue, comments, release(), VIAS, NOW + datetime.timedelta(days=fp.LOOK_DAYS))
        self.assertEqual(end.text_id, "still_listed_closed")
        self.assertTrue(end.close and end.lock)

    def test_left_lists_is_closed_with_build_date(self):
        a = fp.triage(report(), release(), VIAS, [], NOW)
        later = release(lists={"phishing": [("otro.test", False)]}, generated="2026-12-22T04:41:00Z")
        b = fp.daily_look({"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}], later, VIAS,
                          NOW + datetime.timedelta(days=3))
        self.assertEqual(b.text_id, "left_lists")
        self.assertTrue(b.close and b.lock)
        self.assertIn("desde la publicación del 2026-12-22", b.comment)

    def test_issue_title_is_fixed_with_normalised_name(self):
        r = fp.parse_report(event(body("LISTADO.test.")))
        self.assertEqual(fp.triage(r, release(), VIAS, [], NOW).title, "Aviso de falso positivo: listado.test")
        bad = fp.parse_report(event(body("$(id)")))
        self.assertEqual(fp.triage(bad, release(), VIAS, [], NOW).title, "Aviso de falso positivo")

    def test_closed_report_is_locked_as_resolved(self):
        a = fp.triage(report("otro.test"), release(), VIAS, [], NOW)
        self.assertTrue(a.close and a.lock)
        self.assertEqual(fp.LOCK_REASON, "resolved")

    def test_still_listed_close_adds_review_label(self):
        a = fp.triage(report(), release(), VIAS, [], NOW)
        end = fp.daily_look({"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}], release(),
                            VIAS, NOW + datetime.timedelta(days=15))
        self.assertEqual(end.add_labels, ("sigue-listado",))
        self.assertEqual(a.add_labels, ())

    def test_duplicate_is_closed_with_its_number(self):
        others = [{"number": 3, "author": "otra", "created_at": NOW - datetime.timedelta(days=2), "open": True,
                   "name": "listado.test"}]
        a = fp.triage(report(), release(), VIAS, others, NOW)
        self.assertEqual(a.text_id, "duplicate")
        self.assertIn("#3", a.comment)
        self.assertTrue(a.close)

    def test_flood_over_three_per_account_or_twenty_open_is_closed(self):
        mine = [{"number": i, "author": "alguien", "created_at": NOW - datetime.timedelta(hours=i), "open": False,
                 "name": None} for i in range(1, 4)]
        self.assertEqual(fp.triage(report(), release(), VIAS, mine, NOW).text_id, "over_limit")
        self.assertNotEqual(fp.triage(report(), release(), VIAS, mine[:2], NOW).text_id, "over_limit")
        old = [dict(m, created_at=NOW - datetime.timedelta(days=2)) for m in mine]
        self.assertNotEqual(fp.triage(report(), release(), VIAS, old, NOW).text_id, "over_limit")
        many = [{"number": 100 + i, "author": "u%d" % i, "created_at": NOW - datetime.timedelta(days=3), "open": True,
                 "name": "n%d.test" % i} for i in range(20)]
        a = fp.triage(report(), release(), VIAS, many, NOW)
        self.assertEqual(a.text_id, "over_limit")
        self.assertTrue(a.close and a.lock)

    def test_no_reply_contains_reporter_text(self):
        marker = "ZQXJ-secreto"
        ev = event(body("listado.test"), author="persona-" + marker)
        ev["issue"]["title"] = marker
        r = fp.parse_report(ev)
        self.assertIsInstance(r, fp.Report)
        for rel in (release(), release(lists={"phishing": [("otro.test", False)]})):
            for a in (fp.triage(r, rel, VIAS, [], NOW), fp.triage(fp.Refusal(7, "p" + marker, NOW), rel, VIAS, [], NOW)):
                self.assertNotIn(marker, a.comment)
                self.assertNotIn(marker, a.title)

    def test_every_report_ends_closed_by_the_workflow(self):
        issue = {"number": 7, "created_at": NOW}
        cases = [(report(), release()), (report(), fp.Unreadable("x")), (report("otro.test"), release()),
                 (report(ask="add"), release())]
        for rep, rel in cases:
            a = fp.triage(rep, rel, VIAS, [], NOW)
            comments = [{"author": fp.BOT, "body": a.comment}]
            day = 0
            while not a.close:
                day += 1
                self.assertLessEqual(day, fp.LOOK_DAYS, rep)
                b = fp.daily_look(issue, comments, rel, VIAS, NOW + datetime.timedelta(days=day))
                if b is not None:
                    a = b
                    comments.append({"author": fp.BOT, "body": b.comment})
            self.assertTrue(a.lock)

    def test_body_edited_after_first_look_changes_nothing(self):
        a = fp.triage(report(), release(), VIAS, [], NOW)
        issue = {"number": 7, "created_at": NOW, "body": body("otro.test")}
        b = fp.daily_look(issue, [{"author": fp.BOT, "body": a.comment}], release(), VIAS,
                          NOW + datetime.timedelta(days=15))
        self.assertIn("`listado.test` sigue figurando", b.comment)

    def test_first_comment_from_another_author_is_ignored(self):
        a = fp.triage(report(), release(), VIAS, [], NOW)
        forged = [{"author": "alguien", "body": a.comment.replace("listado.test", "otro.test")}]
        self.assertIsNone(fp.daily_look({"number": 7, "created_at": NOW}, forged, release(), VIAS,
                                        NOW + datetime.timedelta(days=20)))
        mixed = forged + [{"author": fp.BOT, "body": a.comment}]
        b = fp.daily_look({"number": 7, "created_at": NOW}, mixed, release(), VIAS, NOW + datetime.timedelta(days=20))
        self.assertIn("`listado.test`", b.comment)


class Unreadable(unittest.TestCase):
    def assertT9(self, rel):
        self.assertIsInstance(rel, fp.Unreadable)
        a = fp.triage(report(), rel, VIAS, [], NOW)
        self.assertEqual(a.text_id, "lists_unreadable")
        self.assertFalse(a.close)

    def test_list_sha256_mismatch_replies_t9(self):
        self.assertT9(release(tamper=lambda d: (d / "phishing.kfl").write_bytes(kfl([("otro.test", False)]))))

    def test_unknown_list_format_replies_t9(self):
        self.assertT9(release(lists={"phishing": b"KFL3" + bytes(40)}))

    def test_missing_manifest_or_list_replies_t9(self):
        self.assertT9(release(tamper=lambda d: (d / "manifest.json").unlink()))
        self.assertT9(release(tamper=lambda d: (d / "phishing.kfl").unlink()))
        self.assertT9(release(tamper=lambda d: (d / "manifest.json").write_text('{"format": 1, "format": 1}')))
        self.assertT9(release(manifest_extra={"extra": 1}))

    def test_unreadable_release_replies_t9_never_listed_or_not(self):
        a = fp.triage(report(), fp.Unreadable("x"), VIAS, [], NOW)
        for claim in ("figura en la lista", "no figura en las listas", "sigue figurando", "ya no figura",
                      "is in the", "is not in the lists", "is still in", "is no longer in"):
            self.assertNotIn(claim, a.comment)
        self.assertIn("no podemos decir si `listado.test` figura en ellas", " ".join(a.comment.split()))

    def test_read_release_accepts_withheld_manifest(self):
        rel = release(manifest_extra={"withheld": ["malware"]})
        self.assertIsInstance(rel, fp.Release)
        self.assertEqual(fp.triage(report(), rel, VIAS, [], NOW).text_id, "listed_facts")

    def withheld(self):
        return release(lists={"ads": [("anuncio.test", False)]}, manifest_extra={"withheld": ["phishing"]})

    def test_withheld_kind_never_gives_not_listed(self):
        a = fp.triage(report("listado.test"), self.withheld(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "lists_inconclusive")
        self.assertFalse(a.close)

    def test_withheld_kind_never_gives_left_lists(self):
        a = fp.triage(report(), release(), VIAS, [], NOW)
        issue = {"number": 7, "created_at": NOW}
        comments = [{"author": fp.BOT, "body": a.comment}]
        self.assertIsNone(fp.daily_look(issue, comments, self.withheld(), VIAS, NOW + datetime.timedelta(days=3)))
        end = fp.daily_look(issue, comments, self.withheld(), VIAS, NOW + datetime.timedelta(days=14))
        self.assertNotEqual(end.text_id, "left_lists")
        pending = fp.triage(report(), fp.Unreadable("x"), VIAS, [], NOW)
        b = fp.daily_look(issue, [{"author": fp.BOT, "body": pending.comment}], self.withheld(), VIAS,
                          NOW + datetime.timedelta(days=3))
        self.assertEqual(b.text_id, "lists_inconclusive")

    def test_withheld_kind_keeps_the_report_in_the_relation(self):
        r = fp.monthly_relation([{"number": 12, "name": "listado.test"}], self.withheld(), NOW)
        self.assertEqual((r.still, r.actions, r.unchecked), ([], [], [12]))

    def test_withheld_kind_still_answers_a_name_in_a_list_present(self):
        a = fp.triage(report("anuncio.test"), self.withheld(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "listed_facts")

    def caution(self, phishing=(("listado.test", False),)):
        return release(lists={"phishing": list(phishing), "shorteners": [("corto.test", False)],
                              "hosting": [("aloja.test", True), ("exacto.aloja2.test", False)]})

    def test_name_only_in_a_caution_list_is_never_not_listed(self):
        for name in ("corto.test", "x.aloja.test", "aloja.test", "exacto.aloja2.test"):
            a = fp.triage(report(name), self.caution(), VIAS, [], NOW)
            self.assertEqual(a.text_id, "lists_inconclusive", name)
        self.assertEqual(fp.triage(report("otro.test"), self.caution(), VIAS, [], NOW).text_id, "not_listed")
        a = fp.triage(report(), release(), VIAS, [], NOW)
        issue, comments = {"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}]
        moved = release(lists={"phishing": [("otro.test", False)], "hosting": [("listado.test", False)]})
        self.assertIsNone(fp.daily_look(issue, comments, moved, VIAS, NOW + datetime.timedelta(days=3)))

    def full(self, **extra):
        """Every blocking kind published, and both «Precaución» lists."""
        lists = {"phishing": [("listado.test", False)], "malware": [("malo.test", False)],
                 "ads": [("anuncio.test", False)], "trackers": [("rastreo.test", False)],
                 "shorteners": [("corto.test", False), ("doble.test", False)],
                 "hosting": [("aloja.test", True), ("doble.test", False)]}
        lists.update(extra)
        return release(lists={k: v for k, v in lists.items() if v is not None})

    def test_name_only_in_one_caution_list_gets_t5p_and_is_closed(self):
        a = fp.triage(report("corto.test"), self.full(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "caution_only")
        self.assertTrue(a.close and a.lock)
        self.assertEqual(a.add_labels, ())
        self.assertEqual(state_of(a)["state"], "closed")
        flat = " ".join(a.comment.split())
        self.assertIn("Según las listas publicadas por EgtKorin el 2026-12-19, `corto.test` no figura en ninguna "
                      "lista de peligro, pero figura en la lista de «Precaución» de acortadores de enlaces.", flat)
        self.assertIn("`corto.test` is not in any danger list, but it is in the \"Caution\" list of link shorteners.",
                      flat)
        self.assertIn("En EgtKorin produce un aviso de precaución, no un bloqueo. Como no se bloquea, no hay nada que "
                      "permitir.", flat)
        self.assertIn("produces a caution warning, not a block. Since it is not blocked, there is nothing to allow.",
                      flat)
        # Counsel's note of 2026-12-20: a caution list never blocks, so there is no «Permitir este dominio» to tap.
        self.assertNotIn("Permitir este dominio", flat)
        self.assertNotIn("Allow this domain", flat)
        self.assertTrue(a.comment.rstrip().endswith(fp.CLOSING["en"]))
        b = fp.triage(report("x.aloja.test"), self.full(), VIAS, [], NOW)
        self.assertEqual(b.text_id, "caution_only")
        self.assertIn("`aloja.test` no figura en ninguna lista de peligro, pero figura en la lista de «Precaución» "
                      "de alojamientos gratuitos.", " ".join(b.comment.split()))
        self.assertIn("\"Caution\" list of free hosting.", " ".join(b.comment.split()))

    def test_t5p_only_when_its_conditions_hold(self):
        self.assertEqual(fp.triage(report("doble.test"), self.full(), VIAS, [], NOW).text_id, "lists_inconclusive")
        for kind in ("phishing", "malware", "ads", "trackers"):
            rel = self.full(**{kind: None})
            self.assertEqual(fp.triage(report("corto.test"), rel, VIAS, [], NOW).text_id, "lists_inconclusive", kind)
        lists = {"malware": [("malo.test", False)], "ads": [("anuncio.test", False)],
                 "trackers": [("rastreo.test", False)], "shorteners": [("corto.test", False)]}
        withheld = release(lists=lists, manifest_extra={"withheld": ["phishing"]})
        self.assertEqual(fp.triage(report("corto.test"), withheld, VIAS, [], NOW).text_id, "lists_inconclusive")
        danger = self.full(phishing=[("corto.test", False)])
        self.assertEqual(fp.triage(report("corto.test"), danger, VIAS, [], NOW).text_id, "listed_facts")
        parent = self.full(malware=[("aloja.test", False)])
        self.assertEqual(fp.triage(report("x.aloja.test"), parent, VIAS, [], NOW).text_id, "listed_facts")
        self.assertEqual(fp.triage(report("otro.test"), self.full(), VIAS, [], NOW).text_id, "not_listed")

    def test_t5p_is_a_final_answer_in_the_daily_look(self):
        issue = {"number": 7, "created_at": NOW}
        for first in (fp.triage(report("corto.test"), fp.Unreadable("x"), VIAS, [], NOW),
                      fp.triage(report("corto.test"), self.full(phishing=[("corto.test", False)]), VIAS, [], NOW)):
            end = fp.daily_look(issue, [{"author": fp.BOT, "body": first.comment}], self.full(), VIAS,
                                NOW + datetime.timedelta(days=2))
            self.assertEqual(end.text_id, "caution_only")
            self.assertTrue(end.close and end.lock)
            self.assertEqual(end.add_labels, ())

    def test_caution_list_that_does_not_match_its_manifest_is_unreadable(self):
        bad = release(lists={"phishing": [("listado.test", False)], "hosting": b"KFL3" + bytes(40)})
        self.assertIsInstance(bad, fp.Unreadable)

    def test_a_list_of_names_that_is_incomplete_never_gives_not_listed(self):
        self.assertEqual(fp.triage(report("otro.test"), self.full(), VIAS, [], NOW).text_id, "not_listed")
        lists = {"phishing": [("listado.test", False)], "malware": [("malo.test", False)],
                 "ads": [("anuncio.test", False)], "trackers": [("rastreo.test", False)],
                 "shorteners": [("corto.test", False)], "hashes": b"KHS1"}
        rel = release(lists=lists, manifest_extra={"incomplete": ["phishing"]})
        self.assertIsInstance(rel, fp.Release)
        for name in ("otro.test", "corto.test"):
            self.assertEqual(fp.triage(report(name), rel, VIAS, [], NOW).text_id, "lists_inconclusive", name)
        self.assertEqual(fp.triage(report("malo.test"), rel, VIAS, [], NOW).text_id, "listed_facts")
        # A list of hashes has no names: nothing to doubt.
        rel = release(lists=lists, manifest_extra={"incomplete": ["hashes"]})
        self.assertEqual(fp.triage(report("otro.test"), rel, VIAS, [], NOW).text_id, "not_listed")

    def test_malformed_incomplete_is_unreadable(self):
        for bad in (None, "phishing", [1], ["phishing", "phishing"], ["ads"]):
            rel = release(manifest_extra={"incomplete": bad})
            self.assertIsInstance(rel, fp.Unreadable, bad)

    def test_kind_both_published_and_withheld_is_unreadable(self):
        self.assertIsInstance(release(manifest_extra={"withheld": ["phishing"]}), fp.Unreadable)

    def test_t9_closes_after_14_days_with_second_paragraph(self):
        a = fp.triage(report(), fp.Unreadable("x"), VIAS, [], NOW)
        issue = {"number": 7, "created_at": NOW}
        comments = [{"author": fp.BOT, "body": a.comment}]
        self.assertIsNone(fp.daily_look(issue, comments, fp.Unreadable("x"), VIAS, NOW + datetime.timedelta(days=5)))
        end = fp.daily_look(issue, comments, fp.Unreadable("x"), VIAS, NOW + datetime.timedelta(days=14))
        self.assertEqual(end.text_id, "lists_unreadable_closed")
        self.assertTrue(end.close and end.lock)
        self.assertIn("No ha sido posible consultar las listas durante el periodo de comprobación", end.comment)

    def test_t9_then_readable_answers_once(self):
        a = fp.triage(report(), fp.Unreadable("x"), VIAS, [], NOW)
        issue = {"number": 7, "created_at": NOW}
        comments = [{"author": fp.BOT, "body": a.comment}]
        b = fp.daily_look(issue, comments, release(), VIAS, NOW + datetime.timedelta(days=2))
        self.assertEqual(b.text_id, "listed_facts")
        comments.append({"author": fp.BOT, "body": b.comment})
        self.assertIsNone(fp.daily_look(issue, comments, release(), VIAS, NOW + datetime.timedelta(days=3)))

    def test_a_publication_read_that_cannot_answer_is_t9b_never_t9(self):
        a = fp.triage(report(), self.withheld(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "lists_inconclusive")
        self.assertEqual(state_of(a)["state"], "pending")
        flat = " ".join(a.comment.split())
        self.assertIn("Con las listas publicadas por EgtKorin el 2026-12-19 no podemos darte una respuesta sobre "
                      "`listado.test`.", flat)
        self.assertIn("With the lists published by EgtKorin on 2026-12-19 we cannot give you an answer about "
                      "`listado.test`.", flat)
        for t9 in ("no puede consultar", "cannot read"):
            self.assertNotIn(t9, flat)
        self.assertTrue(a.comment.rstrip().endswith(fp.CLOSING["en"]))

    def test_t9_then_a_publication_that_cannot_answer_says_t9b_once(self):
        a = fp.triage(report(), fp.Unreadable("x"), VIAS, [], NOW)
        issue, comments = {"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}]
        b = fp.daily_look(issue, comments, self.withheld(), VIAS, NOW + datetime.timedelta(days=3))
        self.assertEqual(b.text_id, "lists_inconclusive")
        self.assertFalse(b.close)
        comments.append({"author": fp.BOT, "body": b.comment})
        self.assertIsNone(fp.daily_look(issue, comments, self.withheld(), VIAS, NOW + datetime.timedelta(days=4)))
        end = fp.daily_look(issue, comments, fp.Unreadable("x"), VIAS, NOW + datetime.timedelta(days=14))
        self.assertEqual(end.text_id, "lists_inconclusive_closed")
        self.assertTrue(end.close and end.lock)
        self.assertNotIn("No ha sido posible consultar", end.comment)

    def test_t9b_closes_after_14_days_with_its_own_closing(self):
        a = fp.triage(report(), self.withheld(), VIAS, [], NOW)
        issue, comments = {"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}]
        self.assertIsNone(fp.daily_look(issue, comments, self.withheld(), VIAS, NOW + datetime.timedelta(days=5)))
        for rel in (self.withheld(), fp.Unreadable("x")):
            end = fp.daily_look(issue, comments, rel, VIAS, NOW + datetime.timedelta(days=14))
            self.assertEqual(end.text_id, "lists_inconclusive_closed")
            self.assertTrue(end.close and end.lock)
            self.assertEqual(end.add_labels, ())
            flat = " ".join(end.comment.split())
            self.assertIn("no ha sido posible darte una respuesta sobre `listado.test`. Este aviso se cierra sin "
                          "resultado.", flat)
            self.assertIn("it was not possible to give you an answer about `listado.test`.", flat)
        t9 = fp.triage(report(), fp.Unreadable("x"), VIAS, [], NOW)
        end = fp.daily_look(issue, [{"author": fp.BOT, "body": t9.comment}], self.withheld(), VIAS,
                            NOW + datetime.timedelta(days=14))
        self.assertEqual(end.text_id, "lists_inconclusive_closed")

    def test_read_release_reads_retirada_fields(self):
        rel = release(counts={"version": 1, "sources": {}, "retirada_relisted": 4, "retirada_lines": 9,
                              "retirada_relisted_since": "2026-12-10"})
        self.assertEqual(rel.counts, {"retirada_relisted": 4, "retirada_lines": 9,
                                      "retirada_relisted_since": datetime.date(2026, 12, 10)})
        self.assertIsNone(release(counts="missing").counts)
        self.assertIsNone(release(counts={"version": 1, "sources": {}}).counts)
        self.assertIsNone(release(counts={"version": 1, "sources": {}, "retirada_relisted": -1, "retirada_lines": 0,
                                          "retirada_relisted_since": None}).counts)


OWN = ("EgtKorin", "https://github.com/Egt17baa/EgtKorin/blob/main/data/lists/ads.txt")
ADS_SOURCES = [("Fuente A", "https://a.test/x"), OWN, ("Fuente B", "https://github.com/b-org/b-lists/raw/x.txt")]
BLOCK_ES = ("- **Fuente A**: https://a.test/\n"
            "- **lista del propio proyecto**: se tiene en cuenta en la revisión periódica de las listas\n"
            "- **Fuente B**: https://github.com/b-org/b-lists/issues")
BLOCK_EN = ("- **Fuente A**: https://a.test/\n"
            "- **the project's own list**: taken into account in the periodic review of the lists\n"
            "- **Fuente B**: https://github.com/b-org/b-lists/issues")


class Multi(unittest.TestCase):
    """Counsel's T6m and T8m: a kind formed from several sources."""

    def ads(self, sources=ADS_SOURCES):
        return release(lists={"ads": [("propio.test", False), ("tercero.test", False)],
                              "phishing": [("listado.test", False)]}, sources={"ads": sources})

    def test_multi_source_kind_never_attributes_to_a_source_that_may_not_list_it(self):
        a = fp.triage(report("tercero.test"), self.ads(), VIAS, [], NOW)
        self.assertEqual(a.text_id, "listed_facts_multi")
        self.assertFalse(a.close)
        for claim in ("porque lo incluye la fuente", "because the source", "Si la fuente lo retira"):
            self.assertNotIn(claim, a.comment)
        self.assertIn("y al menos una de ellas lo incluye", " ".join(a.comment.split()))
        self.assertIn(BLOCK_ES, a.comment)
        self.assertIn(BLOCK_EN, a.comment)
        issue, comments = {"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": a.comment}]
        self.assertIsNone(fp.daily_look(issue, comments, self.ads(), VIAS, NOW + datetime.timedelta(days=3)))
        end = fp.daily_look(issue, comments, self.ads(), VIAS, NOW + datetime.timedelta(days=14))
        self.assertEqual(end.text_id, "still_listed_closed_multi")
        self.assertEqual(end.add_labels, (fp.LABEL_STILL,))
        self.assertNotIn("porque lo incluye la fuente", end.comment)
        self.assertIn(BLOCK_ES, end.comment)
        self.assertIn("sigue figurando en la lista de anuncios", " ".join(end.comment.split()))
        r = fp.monthly_relation([{"number": 12, "name": "tercero.test"}], self.ads(), NOW)
        self.assertEqual((r.still, r.actions), ([12], []))

    def test_name_only_in_the_own_list_gets_the_same_sources_block(self):
        own = fp.triage(report("propio.test"), self.ads(), VIAS, [], NOW)
        third = fp.triage(report("tercero.test"), self.ads(), VIAS, [], NOW)
        self.assertEqual(own.text_id, "listed_facts_multi")
        self.assertEqual(own.comment.replace("propio.test", "N"), third.comment.replace("tercero.test", "N"))
        self.assertNotIn(OWN[1], own.comment)
        self.assertNotIn("**EgtKorin**", own.comment)

    def test_own_list_is_known_by_its_manifest_url_never_by_a_name(self):
        named = [("Fuente A", "https://a.test/x"), ("lista del propio proyecto", "https://c.test/own"),
                 ("EgtKorin", "https://d.test/y")]
        a = fp.triage(report("tercero.test"), self.ads(named), VIAS, [], NOW)
        self.assertNotIn("revisión periódica de las listas\n", a.comment.split("Para pedir")[0])
        self.assertIn("- **lista del propio proyecto**: https://c.test/", a.comment)
        self.assertIn("- **EgtKorin**: https://d.test/", a.comment)

    def test_a_source_held_out_of_the_publication_is_not_named(self):
        vias = dict(VIAS, **{"Fuente C": "https://c.test/issues"})
        a = fp.triage(report("tercero.test"), self.ads(), vias, [], NOW)
        self.assertNotIn("Fuente C", a.comment)
        self.assertNotIn("c.test", a.comment)

    def test_a_kind_whose_one_source_is_the_own_list_is_t9b_never_a_named_source(self):
        rel = self.ads([OWN])
        a = fp.triage(report("propio.test"), rel, VIAS, [], NOW)
        self.assertEqual(a.text_id, "lists_inconclusive")
        for claim in ("**EgtKorin**", OWN[1], "Egt17baa/EgtKorin/issues", "figura en la lista"):
            self.assertNotIn(claim, a.comment)
        first = fp.triage(report("propio.test"), self.ads(), VIAS, [], NOW)
        issue, comments = {"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": first.comment}]
        end = fp.daily_look(issue, comments, rel, VIAS, NOW + datetime.timedelta(days=14))
        self.assertEqual(end.text_id, "still_listed_closed_multi")
        self.assertNotIn("**EgtKorin**", end.comment)

    def test_a_danger_kind_never_uses_the_multi_source_texts(self):
        two = [(SOURCE, "https://hole.cert.pl/x"), ("Otra", "https://otra.test/x")]
        for kind in ("phishing", "malware"):
            rel = release(lists={kind: [("listado.test", False)]}, sources={kind: two})
            a = fp.triage(report(), rel, VIAS, [], NOW)
            self.assertEqual(a.text_id, "lists_inconclusive", kind)
            first = fp.triage(report(), release(), VIAS, [], NOW)
            end = fp.daily_look({"number": 7, "created_at": NOW}, [{"author": fp.BOT, "body": first.comment}], rel,
                                VIAS, NOW + datetime.timedelta(days=14))
            self.assertEqual(end.text_id, "still_listed_closed", kind)
            self.assertNotIn("Otra", end.comment)

    def test_multi_texts_match_counsels_text(self):
        assert_counsels_text(self, MULTI, ("listed_facts_multi", "still_listed_closed_multi"))


def counsels_substitutions(text):
    """{(text id, lang): (old sentence, new sentence)} from the «## Nota del abogado» sections of an opinion: the
    first `id` in the note, then per language «- **Sustituye ES:** «old»» and «- **ES:** «new»» (EN alike)."""
    subs = {}
    for note in text.split("\n## Nota del abogado")[1:]:
        note = note.split("\n## ", 1)[0]
        tid = re.search(r"`([a-z_]+)`", note).group(1)
        for lang, head in (("es", "ES"), ("en", "EN")):
            old = re.search(r"- \*\*Sustituye %s:\*\* «(.*)»$" % head, note, re.M).group(1)
            new = re.search(r"- \*\*%s:\*\* «(.*)»$" % head, note, re.M).group(1)
            subs[(tid, lang)] = (old, new)
    return subs


def assert_counsels_text(test, path, ids):
    """Each text of `ids` in docs/legal/textos-avisos.md is, word for word, the quoted text of counsel's `path`, with
    the substitutions of counsel's later notes in it applied."""
    text = path.read_text(encoding="utf-8")
    subs = counsels_substitutions(text)
    texts = fp.load_texts()
    for tid in ids:
        section = text[text.index("`%s`" % tid):]
        section = section[:section.index("\n## ", 1)] if "\n## " in section else section
        for lang, head in (("es", "**Español:**"), ("en", "**English:**")):
            part = section[section.index(head) + len(head):]
            quote, started = [], False
            for line in part.splitlines():
                if line.startswith(">"):
                    quote.append(line[2:] if line.startswith("> ") else "")
                    started = True
                elif started and line.strip():
                    break
            test.assertTrue(quote, (tid, lang))
            want = " ".join(" ".join(quote).split())
            if (tid, lang) in subs:
                before, after = subs[(tid, lang)]
                test.assertEqual(want.count(before), 1, (tid, lang))
                want = want.replace(before, after)
            test.assertEqual(" ".join(texts[tid][lang].split()), want, (tid, lang))


class Texts(unittest.TestCase):
    def test_nine_texts_match_counsels_round3(self):
        self.assertEqual(tuple(ROUND3_TEXTS_SHA256), fp.TEXTS + ("lists_unreadable_closed",))
        texts = fp.load_texts()
        for tid, want in ROUND3_TEXTS_SHA256.items():
            got = " ".join((texts[tid]["es"] + " " + texts[tid]["en"]).split())
            self.assertEqual(hashlib.sha256(got.encode("utf-8")).hexdigest(), want, tid)

    def test_inconclusive_and_caution_texts_match_counsels_text(self):
        self.assertIn("lists_inconclusive", fp.OTHER_TEXTS)
        assert_counsels_text(self, INCONCLUSIVE, ("lists_inconclusive", "lists_inconclusive_closed", "caution_only"))
        self.assertIn(("caution_only", "es"), counsels_substitutions(INCONCLUSIVE.read_text(encoding="utf-8")))

    def test_r2_unchecked_line_matches_counsels_text(self):
        self.assertIn("relation_unchecked", fp.OTHER_TEXTS)
        text = UNCHECKED.read_text(encoding="utf-8")
        texts = fp.load_texts()
        for lang, head in (("es", "**Español:**"), ("en", "**English:**")):
            part = text[text.index(head) + len(head):].strip().splitlines()[0]
            self.assertTrue(part.startswith("> - "), lang)
            self.assertEqual(texts["relation_unchecked"][lang], part[2:], lang)

    def test_no_pending_lawyer_text_in_triage_texts(self):
        raw = fp.TEXTS_FILE.read_text(encoding="utf-8")
        self.assertNotIn("PENDIENTE-ABOGADO", raw)
        self.assertNotIn("<via-formal>", raw)
        for tid in fp.TEXTS + fp.OTHER_TEXTS:
            self.assertIn(tid, fp.load_texts())

    def test_every_t_reply_ends_with_the_automatic_line(self):
        a = fp.triage(report("otro.test"), release(), VIAS, [], NOW)
        es, en = a.comment.split("\n\n" + fp.CLOSING["es"] + "\n\n")
        self.assertTrue(a.comment.rstrip().endswith(fp.CLOSING["en"]))
        self.assertIn("is not in the lists published by EgtKorin", en)


class Monthly(unittest.TestCase):
    def labelled(self):
        return [{"number": 12, "name": "listado.test"}, {"number": 31, "name": "ido.test"}]

    def test_monthly_relation_lists_still_listed_reports_by_number(self):
        rel = fp.monthly_relation(self.labelled(), release(), NOW)
        self.assertEqual(rel.still, [12])
        self.assertIn("Avisos que siguen listados: 1 (#12).", rel.text)
        self.assertIn("ha salido de las listas desde la relación anterior: 1.", rel.text)
        self.assertNotIn("Se les ha respondido", rel.text)

    def test_monthly_reread_left_lists_gets_t7(self):
        rel = fp.monthly_relation(self.labelled(), release(), NOW)
        self.assertEqual([(a.number, a.text_id) for a in rel.actions], [(31, "left_lists")])
        self.assertEqual(rel.actions[0].remove_labels, ("sigue-listado",))
        self.assertIn("`ido.test` ya no figura", rel.actions[0].comment)

    def test_monthly_relation_empty_and_unreadable(self):
        self.assertIn("no hay avisos que sigan listados", fp.monthly_relation([], release(), NOW).text)
        r = fp.monthly_relation(self.labelled(), fp.Unreadable("x"), NOW)
        self.assertEqual((r.still, r.actions), ([12, 31], []))
        self.assertIn("no ha podido consultar las listas publicadas", r.text)

    def test_relation_never_counts_a_report_it_could_not_check_as_still_listed(self):
        rel = release(lists={"phishing": [("listado.test", False)], "malware": [], "ads": [], "trackers": [],
                             "shorteners": [("corto.test", False), ("doble.test", False)],
                             "hosting": [("doble.test", False)]})
        labelled = self.labelled() + [{"number": 44, "name": "corto.test"}, {"number": 45, "name": "doble.test"}]
        r = fp.monthly_relation(labelled, rel, NOW)
        self.assertEqual((r.still, [a.number for a in r.actions], r.unchecked), ([12], [31], [44, 45]))
        self.assertIn("- Avisos que siguen listados: 1 (#12).\n- Avisos que no se han podido comprobar con esta "
                      "publicación y siguen en la relación: 2.\n- Avisos cuyo dominio ha salido de las listas desde "
                      "la relación anterior: 1.", r.text)
        self.assertIn("- Reports still listed: 1 (#12).\n- Reports that could not be checked with this publication "
                      "and remain in this list: 2.\n- Reports whose domain has left the lists", r.text)
        self.assertNotIn("#44", r.text)
        self.assertNotIn("#45", r.text)
        self.assertIn("Hay 3 avisos en la relación", fp.watchdog(r, None, NOW))
        withheld = release(lists={"ads": [("anuncio.test", False)]}, manifest_extra={"withheld": ["phishing"]})
        r = fp.monthly_relation([{"number": 12, "name": "listado.test"}], withheld, NOW)
        self.assertEqual((r.still, r.actions, r.unchecked), ([], [], [12]))
        for absent in ("siguen listados", "still listed", "no hay avisos que sigan listados", "(—)"):
            self.assertNotIn(absent, r.text)
        self.assertIn("Relación del 2026-12-20, hecha con la publicación de las listas del 2026-12-19.\n\n"
                      "- Avisos que no se han podido comprobar con esta publicación y siguen en la relación: 1.\n"
                      "- Avisos cuyo dominio ha salido de las listas desde la relación anterior: 0.", r.text)
        self.assertIn("- Reports that could not be checked with this publication and remain in this list: 1.\n"
                      "- Reports whose domain has left", r.text)
        self.assertIn("Hay 1 avisos en la relación", fp.watchdog(r, None, NOW))

    def test_relation_without_unchecked_reports_has_no_unchecked_line(self):
        r = fp.monthly_relation(self.labelled(), release(), NOW)
        self.assertIn("- Avisos que siguen listados: 1 (#12).\n- Avisos cuyo dominio ha salido", r.text)
        self.assertNotIn("no se han podido comprobar", r.text)
        self.assertNotIn("could not be checked", r.text)

    def test_relation_names_no_domain(self):
        for rel in (release(), fp.Unreadable("x")):
            r = fp.monthly_relation(self.labelled(), rel, NOW)
            for t in (r.text, fp.watchdog(r, None, NOW) or ""):
                self.assertNotIn("listado.test", t)
                self.assertNotIn("ido.test", t)

    def test_watchdog_posts_fixed_text_after_45_days_without_record(self):
        r = fp.monthly_relation(self.labelled(), release(), NOW)
        t = fp.watchdog(r, NOW.date() - datetime.timedelta(days=46), NOW)
        self.assertIn("Hay 1 avisos en la relación y no consta ninguna revisión", t)
        self.assertIn("(última anotada: 2026-11-04)", t)
        self.assertIn("(last recorded: none)", fp.watchdog(r, None, NOW))

    def test_watchdog_silent_with_recent_record_or_empty_relation(self):
        r = fp.monthly_relation(self.labelled(), release(), NOW)
        self.assertIsNone(fp.watchdog(r, NOW.date() - datetime.timedelta(days=10), NOW))
        self.assertIsNone(fp.watchdog(fp.monthly_relation([], release(), NOW), None, NOW))

    def test_review_dates_are_read_from_the_record(self):
        text = ("# x\n\n- 2026-11-02 · relación del 2026-11-01 · avisos en la relación: 2 · revisados: 2\n"
                "- 2026-12-03 · nombres vueltos a listar: 1 · revisados: 1\n")
        self.assertEqual(fp.last_review(text), datetime.date(2026, 11, 2))
        self.assertEqual(fp.last_relisted_look(text), datetime.date(2026, 12, 3))
        self.assertIsNone(fp.last_review(""))


class Relisted(unittest.TestCase):
    def rel(self, n, since):
        return release(counts={"version": 1, "sources": {}, "retirada_relisted": n, "retirada_lines": 5,
                               "retirada_relisted_since": since})

    def test_watchdog_relisted_posts_after_7_days_without_a_look(self):
        t = fp.watchdog_relisted(self.rel(3, "2026-12-10"), None, NOW)
        self.assertIn("Hay 3 nombres retirados que una fuente ha vuelto a listar", t)
        t = fp.watchdog_relisted(self.rel(3, "2026-12-01"), datetime.date(2026, 12, 12), NOW)
        self.assertIsNotNone(t)

    def test_watchdog_relisted_silent_on_zero_or_recent_look(self):
        self.assertIsNone(fp.watchdog_relisted(self.rel(0, None), None, NOW))
        self.assertIsNone(fp.watchdog_relisted(self.rel(3, "2026-12-16"), None, NOW))
        self.assertIsNone(fp.watchdog_relisted(self.rel(3, "2026-12-01"), datetime.date(2026, 12, 15), NOW))
        self.assertIsNone(fp.watchdog_relisted(self.rel(3, "2026-12-01"), None, NOW,
                                               last_posted=datetime.date(2026, 12, 17)))

    def test_watchdog_relisted_text_has_the_count_only(self):
        t = fp.watchdog_relisted(self.rel(3, "2026-12-01"), None, NOW)
        self.assertEqual(re.findall(r"\d+", t), ["3", "3"])
        self.assertNotIn("listado.test", t)

    def test_watchdog_relisted_unreadable_release_posts_could_not_read(self):
        for rel in (fp.Unreadable("x"), release(counts="missing")):
            t = fp.watchdog_relisted(rel, None, NOW)
            self.assertIn("no ha podido leer los recuentos de la publicación vigente", t)


DAY1 = datetime.datetime(2027, 1, 1, 6, 17, tzinfo=datetime.timezone.utc)


def run_schedule(api, rel, now):
    """on_schedule, with what it prints."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        fp.on_schedule(api, rel, VIAS, now)
    return out.getvalue()


class Schedule(unittest.TestCase):
    def test_report_with_no_first_comment_is_answered_by_the_daily_look(self):
        api = FakeApi().issue(5, body("listado.test")).issue(6, body("otro.test"))
        api.issue(8, body("listado.test"), created=NOW - datetime.timedelta(minutes=20))
        log = run_schedule(api, release(), NOW)
        record = fp._own_records(api.comments(5))[0]
        self.assertEqual((record["name"], record["state"]), ("listado.test", "listed"))
        self.assertEqual(api.issues[5]["title"], "Aviso de falso positivo: listado.test")
        self.assertEqual(api.issues[5]["state"], "open")
        self.assertEqual((api.issues[6]["state"], api.issues[6]["locked"]), ("closed", True))
        self.assertIn("`otro.test` no figura", api.notes[6][0]["body"])
        self.assertEqual(api.notes[8], [])  # less than an hour: the run at opening may still be on it

    def test_report_recorded_closed_but_still_open_is_closed_again(self):
        a = fp.triage(report("otro.test", number=5), release(), VIAS, [], NOW)
        api = FakeApi().issue(5, body("otro.test")).note(5, a.comment)
        log = run_schedule(api, release(), NOW)
        self.assertEqual((api.issues[5]["state"], api.issues[5]["locked"]), ("closed", True))
        self.assertEqual(len(api.notes[5]), 1)

    def test_unanswered_reports_do_not_hold_the_limit_forever(self):
        api = FakeApi()
        for k in range(1, 23):
            api.issue(k, body("n%d.test" % k), author="u%d" % k)
        log = run_schedule(api, release(), NOW)
        for k in range(1, 23):
            self.assertEqual(api.issues[k]["state"], "closed", k)

    def test_one_failing_report_does_not_stop_the_others_or_the_watchdogs(self):
        api = FakeApi(fail=[("GET", "/issues/5/comments")]).issue(5, body("otro.test")).issue(6, body("otro.test"))
        log = run_schedule(api, release(counts="missing"), NOW)
        self.assertEqual(api.issues[6]["state"], "closed")
        self.assertIn("::warning::fp-triage: look at #5 failed: HTTPError", log)
        (tracking,) = api.bot_issues()
        self.assertIn("no ha podido leer los recuentos", api.notes[tracking][-1]["body"])

    def test_a_failing_relation_does_not_stop_the_relisted_watchdog(self):
        api = FakeApi(fail=[("GET", "/issues?state=closed")])
        log = run_schedule(api, release(counts="missing"), DAY1)
        (tracking,) = api.bot_issues()
        self.assertIn("no ha podido leer los recuentos", api.notes[tracking][-1]["body"])

    def test_a_failing_t7_in_the_relation_does_not_stop_the_others(self):
        api = FakeApi(fail=[("DELETE", "/issues/3/")])
        for k, name in ((3, "ido.test"), (4, "ido2.test")):
            api.issue(k, body(name), state="closed", labels=[fp.LABEL_STILL])
            api.note(k, fp.marker({"name": name, "state": "listed"}))
        log = run_schedule(api, release(), DAY1)
        self.assertEqual(api.issues[4]["labels"], [])
        (tracking,) = api.bot_issues()
        self.assertTrue(any("Relación del 2027-01-01" in c["body"] for c in api.notes[tracking]))


class Tracking(unittest.TestCase):
    def labelled(self, api):
        api.issue(3, body("listado.test"), state="closed", labels=[fp.LABEL_STILL])
        api.note(3, fp.marker({"name": "listado.test", "state": "listed"}))
        return api

    def test_tracking_issue_is_not_locked_when_created(self):
        api = self.labelled(FakeApi(refuse_locked=True))
        run_schedule(api, release(), DAY1)
        (tracking,) = api.bot_issues()
        self.assertFalse(api.issues[tracking]["locked"])
        self.assertTrue(any("Relación del 2027-01-01" in c["body"] for c in api.notes[tracking]))
        self.assertTrue(any("no consta ninguna revisión" in c["body"] for c in api.notes[tracking]))

    def test_tracking_post_survives_a_locked_issue_refusal(self):
        api = self.labelled(FakeApi(refuse_locked=True))
        title = fp.fill(fp.text("tracking_title", "es"), {}) + " / " + fp.fill(fp.text("tracking_title", "en"), {})
        api.issue(40, "x", author=fp.BOT, title=title)
        api.issues[40]["locked"] = True
        log = run_schedule(api, release(counts="missing"), DAY1)
        posts = [p for m, p, _ in api.log if m == "POST" and p == "/issues/40/comments"]
        self.assertEqual(len(posts), 3)  # the relation, R5 and R10, each tried
        self.assertEqual(log.count("::warning::"), 3)
        self.assertEqual(api.issues[3]["labels"], [{"name": fp.LABEL_STILL}])


class ErrorsAreClosed(unittest.TestCase):
    """An HTTPError is a response too: every branch that catches one closes it, or Python 3.14 warns on stderr
    (ResourceWarning, with the status in the text). The fake API holds each error, so the collector cannot close
    it first and only an explicit close counts."""

    def assert_closed(self, errors):
        self.assertTrue(errors)
        for e in errors:
            self.assertTrue(e.fp.closed, e)

    def test_errors_caught_by_the_daily_run_are_closed(self):
        tracking = fp.fill(fp.text("tracking_title", "es"), {}) + " / " + fp.fill(fp.text("tracking_title", "en"), {})
        gone = FakeApi(refuse_locked=True, fail=[("DELETE", "/issues/3/")])
        gone.issue(3, body("ido.test"), state="closed", labels=[fp.LABEL_STILL])
        gone.note(3, fp.marker({"name": "ido.test", "state": "listed"}))
        gone.issues[3]["locked"] = True
        scenarios = [
            (FakeApi(fail=[("GET", "/issues/5/comments")]).issue(5, body("otro.test")), NOW, "missing"),  # the look
            (FakeApi(fail=[("GET", "/issues?state=open")]), DAY1, "missing"),  # listing, relation, relisted
            (FakeApi(fail=[("GET", "/issues?state=closed")]), DAY1, "missing"),  # relation
            (gone, DAY1, None),  # T7 and label of a report whose name is no longer listed
            (FakeApi(fail=[("POST", "/issues/40/comments")]).issue(40, "x", author=fp.BOT, title=tracking),
             DAY1, "missing"),  # posts on the tracking issue
        ]
        for api, now, counts in scenarios:
            run_schedule(api, release(counts=counts), now)
            self.assert_closed(api.errors)

    def test_error_reading_another_record_at_opening_is_closed(self):
        api = FakeApi(fail=[("GET", "/issues/5/comments")]).issue(5, body("otro.test")).issue(7, body("listado.test"))
        with contextlib.redirect_stdout(io.StringIO()):
            fp.on_opened(api, event(body("listado.test")), release(), VIAS, NOW)
        self.assert_closed(api.errors)

    def test_error_downloading_the_release_is_closed(self):
        errors = []

        def refuse(req, timeout):
            errors.append(urllib.error.HTTPError(req.full_url, 404, "nf", {}, io.BytesIO(b"Not Found")))
            raise errors[-1]

        with tempfile.TemporaryDirectory() as d, unittest.mock.patch("urllib.request.urlopen", refuse):
            fp.download_release("o/r", d)
        self.assert_closed(errors)

    def test_a_file_of_the_release_cut_half_way_is_left_out(self):
        whole = json.dumps({"format": 1, "lists": []}).encode() + b" " * 100

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                half = whole[:60]
                if self.server.cut == "chunked":
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(half), half))
                    return
                self.send_header("Content-Length", str(len(whole)))
                self.end_headers()
                self.wfile.write(half if self.server.cut else whole)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.shutdown)
        real = urllib.request.urlopen

        def local(req, timeout):
            return real("http://127.0.0.1:%d/x" % server.server_port, timeout=timeout)

        for cut, files in ((None, {"manifest.json", "source-counts.json"}), ("length", set()), ("chunked", set())):
            server.cut = cut
            with tempfile.TemporaryDirectory() as d, unittest.mock.patch("urllib.request.urlopen", local):
                fp.download_release("o/r", d)
                self.assertEqual({p.name for p in Path(d).iterdir()}, files, cut)


class Workflow(unittest.TestCase):
    def text(self):
        return WORKFLOW.read_text(encoding="utf-8")

    def test_fp_triage_workflow_writes_only_issues_and_never_interpolates_issue_text(self):
        t = self.text()
        perms = re.findall(r"^([ \t]*)permissions:[ \t]*(.*)$", t, re.M)
        self.assertTrue(perms)
        for indent, value in perms:
            self.assertIn(value.strip(), ("", "{issues: write}"))
        lines = t.splitlines()
        for i, line in enumerate(lines):
            if line.strip() == "permissions:":
                block = []
                for nxt in lines[i + 1:]:
                    if len(nxt) - len(nxt.lstrip()) <= len(line) - len(line.lstrip()):
                        break
                    block.append(nxt.strip())
                self.assertEqual(block, ["issues: write"])
        self.assertNotIn("secrets.", t)
        self.assertNotIn("github.event.issue", t)
        self.assertNotIn("github.event.comment", t)
        self.assertNotIn("pull_request", t)
        for uses in re.findall(r"uses:\s*(\S+)", t):
            self.assertRegex(uses, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
        self.assertRegex(t, r"(?m)^\s*timeout-minutes: 2$")
        self.assertRegex(t, r"(?m)^\s*runs-on: ubuntu-latest$")
        on = t[t.index("\non:"):t.index("\npermissions:")]
        self.assertIn("issues:\n    types: [opened]", on)
        self.assertIn("schedule:", on)
        self.assertNotIn("issue_comment", on)
        self.assertNotIn("workflow_run", on)

    def test_fp_triage_runs_after_lists_yml(self):
        lists = (ROOT / ".github" / "workflows" / "lists.yml").read_text(encoding="utf-8")
        hour = lambda s: tuple(int(x) for x in re.search(r"cron: '(\d+) (\d+) \* \* \*'", s).groups()[::-1])
        self.assertGreater(hour(self.text()), hour(lists))

    def test_fp_triage_uses_no_ai_and_no_secret(self):
        code = (ROOT / "scripts" / "fp_triage.py").read_text(encoding="utf-8").lower()
        for t in (code, self.text().lower()):
            for word in ("openai", "anthropic", "claude", "gemini", "gpt", "llm", "secrets.", "huggingface"):
                self.assertIsNone(re.search(r"\b%s" % re.escape(word), t), word)
        hosts = set(re.findall(r"https://([a-z0-9.-]+)", code))
        self.assertLessEqual(hosts, {"api.github.com", "github.com"})


if __name__ == "__main__":
    unittest.main()
