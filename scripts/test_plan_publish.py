#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for plan_publish.py (what a lists.yml run may sign and publish, and with which baseline)."""
import contextlib
import hashlib
import io
import sys
import tempfile
import json
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_publish as pp  # noqa: E402


class PlanTest(unittest.TestCase):
    def test_schedule_on_main_signs_and_publishes(self):
        p = pp.plan("schedule", on_main=True, has_pub=True, dry_run=False)
        self.assertTrue(p["sign"])
        self.assertTrue(p["publish"])

    def test_push_never_signs(self):
        p = pp.plan("push", on_main=True, has_pub=True, dry_run=False)
        self.assertFalse(p["sign"])
        self.assertFalse(p["publish"])
        self.assertIn("push", p["reason"])

    def test_other_branch_never_signs(self):
        p = pp.plan("workflow_dispatch", on_main=False, has_pub=True, dry_run=False)
        self.assertFalse(p["sign"])
        self.assertFalse(p["publish"])

    def test_missing_public_key_never_signs(self):
        p = pp.plan("schedule", on_main=True, has_pub=False, dry_run=False)
        self.assertFalse(p["sign"])
        self.assertFalse(p["publish"])
        self.assertIn("lists.pub", p["reason"])

    def test_dispatch_dry_run_signs_but_does_not_publish(self):
        p = pp.plan("workflow_dispatch", on_main=True, has_pub=True, dry_run=True)
        self.assertTrue(p["sign"])
        self.assertFalse(p["publish"])

    def test_dry_run_input_ignored_outside_dispatch(self):
        p = pp.plan("schedule", on_main=True, has_pub=True, dry_run=True)
        self.assertTrue(p["publish"])


class BaselineTest(unittest.TestCase):
    def test_complete_uses_previous(self):
        for event in ("schedule", "workflow_dispatch"):
            for bootstrap in (False, True):
                action, _ = pp.baseline("complete", event, publish=True, bootstrap=bootstrap)
                self.assertEqual(action, "previous")

    def test_scheduled_publish_without_baseline_fails_closed(self):
        # I3: an interrupted publish or a deleted release must not publish with no --previous.
        for state in ("none", "first", "incomplete"):
            action, msg = pp.baseline(state, "schedule", publish=True, bootstrap=False)
            self.assertEqual(action, "fail", state)
            self.assertIn("bootstrap", msg)

    def test_dispatch_without_bootstrap_fails_closed(self):
        for state in ("none", "first", "incomplete"):
            action, _ = pp.baseline(state, "workflow_dispatch", publish=True, bootstrap=False)
            self.assertEqual(action, "fail", state)

    def test_bootstrap_only_counts_on_dispatch(self):
        for event in ("schedule", "push"):
            action, _ = pp.baseline("incomplete", event, publish=True, bootstrap=True)
            self.assertEqual(action, "fail", event)

    def test_dispatch_with_bootstrap_publishes_without_previous(self):
        for state in ("none", "first", "incomplete"):
            action, msg = pp.baseline(state, "workflow_dispatch", publish=True, bootstrap=True)
            self.assertEqual(action, "none", state)
            self.assertIn("--previous", msg)

    def test_no_publish_builds_without_previous(self):
        for state in ("none", "first", "incomplete"):
            action, _ = pp.baseline(state, "push", publish=False, bootstrap=False)
            self.assertEqual(action, "none", state)

    def test_unknown_state_fails(self):
        for publish in (True, False):
            action, _ = pp.baseline("weird", "workflow_dispatch", publish=publish, bootstrap=True)
            self.assertEqual(action, "fail")


MANIFEST = b'{"format": 1, "lists": []}'
REPORT = "list ads entries=3\nsource a entries=3 skipped=0\nsource b entries=10 skipped=1\npublishable true\n"


class SourcesTest(unittest.TestCase):
    """Round 3: the per-source counts of the published build (build.out) bound to its manifest."""

    def test_stamp_then_check_round_trip(self):
        out = pp.stamp(REPORT, MANIFEST)
        self.assertTrue(out.startswith("manifest-sha256 %s\n" % hashlib.sha256(MANIFEST).hexdigest()))
        lines, reason = pp.check_sources(out, MANIFEST)
        self.assertIsNone(reason)
        # Round 5: korin (eng3 70d7ce9) wants the header first, equal to the sha256 of --previous.
        self.assertEqual(lines, "manifest-sha256 %s\nsource a entries=3 skipped=0\nsource b entries=10 skipped=1\n"
                         % hashlib.sha256(MANIFEST).hexdigest())

    def test_the_last_field_of_a_source_line_round_trips(self):
        # Plan 5c Task 12 (I-1 (c)): korin's --previous-sources reads ` filtered=<k>` back.
        # So does ` not_reviewed=<k>`, of a source of kind `stalkerware`.
        report = REPORT + "source et entries=2 skipped=0 filtered=30\nsource spy entries=2 skipped=0 not_reviewed=30\n"
        lines, reason = pp.check_sources(pp.stamp(report, MANIFEST), MANIFEST)
        self.assertIsNone(reason)
        self.assertIn("source et entries=2 skipped=0 filtered=30\n", lines)
        self.assertIn("source spy entries=2 skipped=0 not_reviewed=30\n", lines)
        for bad in ("source spy entries=2 skipped=0 not_reviewed=\n", "source et entries=2 skipped=0 filtered=x\n", "source et entries=2 skipped=0 kept=3\n"):
            with self.assertRaises(ValueError):
                pp.stamp(REPORT + bad, MANIFEST)

    def test_the_held_sources_and_the_last_whole_days_go_to_the_next_build(self):
        # Only build.out is bound to the manifest: source-counts.json may be missing or old.
        kept = ["held c", "held-baseline c entries=60", "held d", "whole ads entries=9",
                "whole hashes entries=9 only=a:3,c:0", "whole hosting entries=9 from=a,c",
                "whole malware entries=9 only=a:3,c:9 joined=c", "whole trackers entries=9 from=a,b,c joined=b,c"]
        report = REPORT + "\n".join(["fp a rule=1 removed=2"] + kept + ["growth-baseline none", "publishable true"]) + "\n"
        lines, reason = pp.check_sources(pp.stamp(report, MANIFEST), MANIFEST)
        self.assertIsNone(reason)
        self.assertEqual(lines.split("\n")[1:], REPORT.split("\n")[1:3] + kept + [""])
        for bad in ("held", "held C", "held c:licence", "held-baseline c", "held-baseline c entries=-1", "whole",
                    "whole ads", "whole ads entries=0", "whole ads entries=9 only=", "whole ads entries=9 only=a",
                    "whole ads entries=9 x", "whole ads entries=9 from=", "whole ads entries=9 from=a:1",
                    "whole ads entries=9 from=a,", "whole ads entries=9 only=a:1 from=a",
                    "whole ads entries=9 joined=a", "whole ads entries=9 from=a joined=", "whole ads entries=9 from=a joined=a:1"):
            with self.assertRaises(ValueError, msg=bad):
                pp.stamp(REPORT + bad + "\n", MANIFEST)
            header = pp.stamp(REPORT, MANIFEST)
            self.assertIsNone(pp.check_sources(header + bad + "\n", MANIFEST)[0], bad)

    def test_a_repeated_line_is_refused(self):
        # korin refuses it too, but only the next day, and every day from then on.
        report = REPORT + "held c\nheld-baseline c entries=6\nwhole ads entries=9\n"
        self.assertIsNone(pp.check_sources(pp.stamp(report, MANIFEST), MANIFEST)[1])
        for again in ("source a entries=4 skipped=0", "held c", "held-baseline c entries=7", "whole ads entries=8"):
            with self.assertRaises(ValueError, msg=again):
                pp.stamp(report + again + "\n", MANIFEST)

    def test_a_cut_report_is_refused(self):
        # Without the lines of the held sources, one of them would come back short as if it were new.
        report = "source a entries=3 skipped=0\nheld c\nheld-baseline c entries=6\n"
        for last in ("publishable true\n", "publishable false\n"):
            whole = pp.stamp(report + last, MANIFEST)
            self.assertIsNone(pp.check_sources(whole, MANIFEST)[1])
            for end in range(len(whole) - 1):
                self.assertIsNone(pp.check_sources(whole[:end], MANIFEST)[0], whole[:end])
        # The live check adds its lines after it.
        self.assertIsNone(pp.check_sources(whole + "live-release-hit phishing rule=3 sha256=0123456789ab\n", MANIFEST)[1])

    def test_stamp_refuses_what_check_sources_would_reject(self):
        # Re-review 3 n1: fail before signing, not at publish.
        with self.assertRaises(ValueError):
            pp.stamp(REPORT + "source b entries=x skipped=0\n", MANIFEST)
        with self.assertRaises(ValueError):
            pp.stamp(REPORT + "\r\n", MANIFEST)

    def test_sources_cli_refuses_an_oversized_file_without_loading_it(self):
        # Re-review 3 n2: at most MAX_BUILD_OUT + 1 bytes are read.
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "m.json").write_bytes(MANIFEST)
            (Path(d) / "b.out").write_bytes(pp.stamp(REPORT, MANIFEST).encode() + b"\xc3" * (pp.MAX_BUILD_OUT + 1))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = pp.main(["sources", "--build-out", str(Path(d) / "b.out"), "--manifest", str(Path(d) / "m.json"),
                              "--out", str(Path(d) / "s.txt")])
            self.assertEqual(rc, 3)
            self.assertIn("too large", buf.getvalue())
            self.assertFalse((Path(d) / "s.txt").exists())

    def test_stamp_refuses_a_report_without_source_lines(self):
        with self.assertRaises(ValueError):
            pp.stamp("list ads entries=3\n", MANIFEST)

    def test_missing_build_out_is_unusable(self):
        lines, reason = pp.check_sources(None, MANIFEST)
        self.assertIsNone(lines)
        self.assertIn("missing", reason)

    def test_build_out_of_another_manifest_is_unusable(self):
        # An interrupted publish can leave the counts of one build beside the manifest of another.
        out = pp.stamp(REPORT, b'{"other": 1}')
        lines, reason = pp.check_sources(out, MANIFEST)
        self.assertIsNone(lines)
        self.assertIn("manifest", reason)

    def test_unstamped_empty_or_malformed_build_out_is_unusable(self):
        good = pp.stamp(REPORT, MANIFEST)
        header = good.splitlines()[0] + "\n"
        for text in ("", REPORT, header, header + "list ads entries=3\n", header + "source a entries=x skipped=0\n",
                     header + "source  entries=3 skipped=0\n", "x" * (pp.MAX_BUILD_OUT + 1), good.replace("\n", "\r\n")):
            lines, reason = pp.check_sources(text, MANIFEST)
            self.assertIsNone(lines, repr(text[:60]))
            self.assertTrue(reason)

    def test_build_exit_codes(self):
        self.assertIsNone(pp.build_exit_message(0))
        self.assertIn("do not publish", pp.build_exit_message(2))
        self.assertIn("workflow", pp.build_exit_message(1))
        for rc in (3, 101, 137, -9):
            self.assertTrue(pp.build_exit_message(rc))

    def test_no_sources_state_needs_the_bootstrap_to_publish(self):
        self.assertEqual(pp.baseline("nosources", "schedule", publish=True, bootstrap=False)[0], "fail")
        self.assertEqual(pp.baseline("nosources", "workflow_dispatch", publish=True, bootstrap=False)[0], "fail")
        self.assertEqual(pp.baseline("nosources", "workflow_dispatch", publish=True, bootstrap=True)[0], "none")
        self.assertEqual(pp.baseline("nosources", "push", publish=False, bootstrap=False)[0], "none")


class CliTest(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pp.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_plan_prints_env_lines(self):
        code, out, _ = self.run_main(["plan", "--event", "schedule", "--on-main", "true", "--has-pub", "true",
                                      "--dry-run", ""])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertIn("SIGN=true", lines)
        self.assertIn("PUBLISH=true", lines)
        self.assertIn("HAS_PUB=true", lines)
        self.assertTrue(any(l.startswith("REASON=") for l in lines))

    def test_only_literal_true_is_true(self):
        code, out, _ = self.run_main(["plan", "--event", "schedule", "--on-main", "TRUE", "--has-pub", "true",
                                      "--dry-run", ""])
        self.assertEqual(code, 0)
        self.assertIn("SIGN=false", out.splitlines())

    def test_baseline_fail_exits_1(self):
        code, out, err = self.run_main(["baseline", "--state", "incomplete", "--event", "schedule",
                                        "--publish", "true", "--bootstrap", ""])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("::error::", err)

    def test_baseline_bootstrap_prints_none(self):
        code, out, _ = self.run_main(["baseline", "--state", "first", "--event", "workflow_dispatch",
                                      "--publish", "true", "--bootstrap", "true"])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[-1], "none")

    def test_baseline_complete_prints_previous(self):
        code, out, _ = self.run_main(["baseline", "--state", "complete", "--event", "schedule",
                                      "--publish", "true", "--bootstrap", ""])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[-1], "previous")

    def test_sources_cli(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "manifest.json").write_bytes(MANIFEST)
            (d / "raw").write_text(REPORT, encoding="utf-8")
            code, _, _ = self.run_main(["stamp", "--report", str(d / "raw"), "--manifest", str(d / "manifest.json"),
                                        "--out", str(d / "build.out")])
            self.assertEqual(code, 0)
            code, out, _ = self.run_main(["sources", "--build-out", str(d / "build.out"),
                                          "--manifest", str(d / "manifest.json"), "--out", str(d / "src")])
            self.assertEqual(code, 0)
            src = (d / "src").read_text(encoding="utf-8")
            self.assertEqual(src.count("source "), 2)
            # Round 5: first line exactly `manifest-sha256 <64 lowercase hex>` of the manifest bytes given.
            self.assertEqual(src.split("\n")[0], "manifest-sha256 " + hashlib.sha256(MANIFEST).hexdigest())
            code, out, _ = self.run_main(["sources", "--build-out", str(d / "absent"),
                                          "--manifest", str(d / "manifest.json"), "--out", str(d / "src2")])
            self.assertEqual(code, 3)
            self.assertFalse((d / "src2").exists())
            self.assertIn("missing", out)
            (d / "raw").write_text("nothing\n", encoding="utf-8")
            code, _, _ = self.run_main(["stamp", "--report", str(d / "raw"), "--manifest", str(d / "manifest.json"),
                                        "--out", str(d / "b2")])
            self.assertEqual(code, 1)

    def test_build_exit_cli(self):
        code, out, _ = self.run_main(["build-exit", "--rc", "2"])
        self.assertEqual(code, 0)
        self.assertIn("do not publish", out)
        self.assertEqual(self.run_main(["build-exit", "--rc", "x"])[0], 1)

    def test_bad_arguments_exit_1(self):
        code, _, _ = self.run_main(["nope"])
        self.assertEqual(code, 1)



class Compare(unittest.TestCase):
    """What the build would have said of the last publication, when its counts by source cannot be used."""

    @staticmethod
    def doc(day, sizes, **extra):
        return dict({"format": 1, "generated_at": "2026-01-%02dT04:00:00Z" % day,
                     "lists": [{"id": k, "kind": k, "size": n} for k, n in sizes.items()]}, **extra)

    def test_half_of_it_at_least_as_the_build_asks(self):
        last = self.doc(1, {"ads": 1000, "phishing": 1000})
        lines, bad = pp.compare(last, self.doc(2, {"ads": 500, "phishing": 499, "malware": 1}))
        self.assertEqual(lines, ["list ads: 1000 -> 500 bytes", "list phishing: 1000 -> 499 bytes"])
        self.assertEqual(bad, ["list phishing shrank to less than half"])

    def test_one_that_is_gone_or_withheld(self):
        last = self.doc(1, {"ads": 1000, "phishing": 1000})
        lines, bad = pp.compare(last, self.doc(2, {}, withheld=["ads"]))
        self.assertEqual(lines, ["list ads: 1000 bytes -> withheld", "list phishing: 1000 bytes -> not built"])
        self.assertEqual(bad, ["list phishing was published and is not built"])

    def test_the_last_one_is_older(self):
        self.assertEqual(pp.compare(self.doc(2, {}), self.doc(2, {}))[1], ["the last publication is not older than this one"])

    def test_the_command_says_it_and_never_stops_the_run_but_for_what_it_cannot_read(self):
        with tempfile.TemporaryDirectory() as d:
            last, new = Path(d) / "last", Path(d) / "new"
            last.write_text(json.dumps(self.doc(1, {"ads": 1000})))
            new.write_text(json.dumps(self.doc(2, {"ads": 1})))

            def run():
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    return pp.main(["compare", "--last", str(last), "--manifest", str(new)]), out.getvalue()
            code, said = run()
            self.assertEqual(code, 0)
            self.assertIn("- Against the last publication: list ads: 1000 -> 1 bytes\n", said)
            self.assertIn("::warning::against the last publication: list ads shrank to less than half\n", said)
            new.write_text("{")
            self.assertEqual(run()[0], 1)

    def test_the_rehearsal_compares_with_the_last_publication_in_every_case(self):
        for workflow in ("lists.yml", "lists-dry-run.yml"):
            text = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
            # With its counts, the build does (--previous); without them, this step, from the same verified manifest.
            verified = text.index('if [ "$ok" != true ]; then')
            said = text.index('echo "LAST_MANIFEST=$prev/manifest.json" >> "$GITHUB_ENV"')
            self.assertTrue(verified < said < text.index("decide nosources"), workflow)
            step = text[text.index("- name: against the last publication"):]
            step = step[:step.index("\n      - name:", 10)]
            self.assertIn("if: env.PREVIOUS == '' && env.LAST_MANIFEST != ''\n", step)
            self.assertIn('plan_publish.py compare --last "$LAST_MANIFEST" --manifest "$RUNNER_TEMP/out/manifest.json"', step)
            self.assertLess(text.index("- name: build lists"), text.index("- name: against the last publication"))


if __name__ == "__main__":
    unittest.main()
