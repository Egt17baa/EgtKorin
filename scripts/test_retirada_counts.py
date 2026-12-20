#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The rule-7 counts, end to end (plan 5c Task FP-5c; docs/formats.md, «Recuentos de la regla 7»): the shared vectors
of scripts/testdata/retirada_counts.tsv, which korin's own test (fp.rs, retirada_counts_tsv_agrees) reads too. The
three lines of `korin lists build` become the first-level fields of source-counts.json (publish_lists.py), and
fp_triage.py reads them back as written."""
import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fp_triage  # noqa: E402
import publish_lists as pl  # noqa: E402

VECTORS = Path(__file__).resolve().parent / "testdata" / "retirada_counts.tsv"
UPSTREAM = {"version": 1, "upstream_changed_at": {"cert-polska": "2026-12-20"},
            "url": {"cert-polska": "https://cert.test/domains.txt"}}


def vectors():
    out = []
    for line in VECTORS.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            verdict, lines, relisted, since, report = line.split("\t")
            out.append((verdict, lines, relisted, since, report.split(" | ")))
    return out


class RetiradaCountsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "upstream.json").write_text(json.dumps(UPSTREAM), encoding="utf-8")
        self.manifest = {"lists": []}

    def tearDown(self):
        self.tmp.cleanup()

    def counts(self, report_lines):
        build_out = "source a entries=3 skipped=0\n" + "".join(l + "\n" for l in report_lines) + "publishable true\n"
        return pl.load_source_counts(self.dir, self.manifest, build_out.encode())

    def test_vectors_have_both_verdicts(self):
        verdicts = [v[0] for v in vectors()]
        self.assertGreaterEqual(verdicts.count("ok"), 3)
        self.assertGreaterEqual(verdicts.count("refused"), 8)
        self.assertEqual(set(verdicts), {"ok", "refused"})

    def test_ok_vectors_are_written_at_the_first_level_and_read_back(self):
        for verdict, lines, relisted, since, report in vectors():
            if verdict != "ok":
                continue
            with self.subTest(report=report):
                doc = json.loads(self.counts(report))
                want_since = None if since == "null" else since
                self.assertEqual({k: doc[k] for k in pl.RETIRADA_FIELDS},
                                 {"retirada_lines": int(lines), "retirada_relisted": int(relisted),
                                  "retirada_relisted_since": want_since})
                # The per-source rows stay where they were (the growth baseline, the fallback dates).
                self.assertEqual(doc["sources"]["a"], {"entries": 3})
                path = self.dir / "source-counts.json"
                path.write_bytes(self.counts(report))
                self.assertEqual(fp_triage._read_counts(path), {
                    "retirada_lines": int(lines), "retirada_relisted": int(relisted),
                    "retirada_relisted_since": None if want_since is None
                    else datetime.date.fromisoformat(want_since)})

    def test_refused_vectors_publish_nothing(self):
        for verdict, _, _, _, report in vectors():
            if verdict != "refused":
                continue
            with self.subTest(report=report):
                with self.assertRaises(pl.PublishError) as cm:
                    self.counts(report)
                # The message names the lines, never a domain (there is none to name).
                self.assertIn("retirada", str(cm.exception))

    def test_report_without_the_counts_publishes_nothing(self):
        # A build that did not count rule 7 is never published as if no name were re-listed (Invariant 1).
        with self.assertRaises(pl.PublishError):
            self.counts([])


if __name__ == "__main__":
    unittest.main()
