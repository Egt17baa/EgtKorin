#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Pins job dependencies of the workflows that sign something (read as text: no YAML parser, no new dependency)."""
import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def job_block(workflow, job):
    """The lines of one top-level job (two-space indent) of a workflow file."""
    lines = (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines()
    start = lines.index("  %s:" % job)
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i])), len(lines))
    return lines[start:end]


def needs(block):
    found = [l for l in block if re.match(r"^    needs:", l)]
    if len(found) != 1:
        raise AssertionError("expected one needs: line, got %r" % found)
    value = found[0].split(":", 1)[1].strip()
    return {x.strip() for x in value.strip("[]").split(",") if x.strip()}


class PruebaSignMain(unittest.TestCase):
    def test_signs_only_after_build_emulator_and_reproducible(self):
        # Audit M3: a red build, emulator or reproducible job must not yield a test-key-signed APK on main.
        block = job_block("android.yml", "prueba-sign-main")
        self.assertTrue({"prueba", "build", "emulator", "reproducible"} <= needs(block), needs(block))

    def test_no_status_function_overrides_success(self):
        block = job_block("android.yml", "prueba-sign-main")
        ifs = [l for l in block if re.match(r"^    if:", l)]
        self.assertEqual(len(ifs), 1)
        for fn in ("always()", "cancelled()", "failure()"):
            self.assertNotIn(fn, ifs[0])


def push_trigger(workflow):
    """The lines of the `push:` trigger of a workflow (up to the next trigger key)."""
    lines = (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines()
    start = lines.index("  push:")
    end = next(i for i in range(start + 1, len(lines)) if re.match(r"^  \S", lines[i]) or re.match(r"^\S", lines[i]))
    return lines[start:end]


class ReleaseGateWiring(unittest.TestCase):
    def test_tag_pushes_do_not_start_android_or_core(self):
        # Review I-1: a v* tag push must not start android.yml/core.yml on the tagged SHA, or the release gate
        # would always see an unfinished run of its own (a `branches` filter alone skips tag pushes).
        for wf in ("android.yml", "core.yml"):
            trigger = push_trigger(wf)
            self.assertTrue(any(re.match(r"^    branches:", l) for l in trigger), (wf, trigger))
            self.assertFalse(any(re.match(r"^    tags:", l) for l in trigger), (wf, trigger))

    def test_sign_and_publish_need_the_gate(self):
        self.assertIn("gate", needs(job_block("release.yml", "sign")))
        self.assertIn("gate", needs(job_block("release.yml", "publish")))

    def test_publish_repeats_the_ci_check_before_creating_the_release(self):
        # Review I-1 step 4 and m4: a re-run of publish alone must not reuse an old gate result.
        block = "\n".join(job_block("release.yml", "publish"))
        self.assertIn("scripts/release_gate.py", block)
        self.assertLess(block.index("scripts/release_gate.py"), block.index("gh release create"))


class SignRepeatsTheGate(unittest.TestCase):
    def test_sign_runs_the_gate_before_the_keystore_exists(self):
        # Re-review n1: re-running `sign` alone must not sign with the production key on an old gate result.
        lines = job_block("release.yml", "sign")
        block = "\n".join(lines)
        self.assertIn("      actions: read", lines)
        self.assertIn("scripts/release_gate.py", block)
        self.assertLess(block.index("checkout (sha256 repository)"), block.index("scripts/release_gate.py"))
        self.assertLess(block.index("scripts/release_gate.py"), block.index("APK_KEYSTORE"))


class ListsPerSourceCheck(unittest.TestCase):
    """Round 3: lists.yml keeps the build's per-source counts (build.out) and feeds them back to korin."""

    def test_previous_always_goes_with_previous_sources(self):
        build = "\n".join(job_block("lists.yml", "build"))
        self.assertIn('prev=(--previous "$PREVIOUS" --previous-sources "$PREVIOUS_SOURCES")', build)
        self.assertEqual(build.count('--previous "$'), build.count('--previous-sources "$'), "every --previous needs sources")

    def test_build_out_is_stamped_checked_and_shipped(self):
        build = "\n".join(job_block("lists.yml", "build"))
        self.assertIn("plan_publish.py stamp", build)
        self.assertIn("plan_publish.py sources", build)
        self.assertIn("decide nosources", build)
        self.assertIn("plan_publish.py build-exit", build)
        # The korin build must not be piped through tee: its exit code (2 = safety check, 1 = usage) decides.
        self.assertNotIn('| tee "$RUNNER_TEMP/build.out"', build)
        # Round 5: korin hashes --previous and compares it with the sources header, so the file passed as
        # --previous is the very file the header was checked against (one download, one path).
        self.assertIn('--manifest "$prev/manifest.json"', build)
        self.assertIn('echo "PREVIOUS=$prev/manifest.json"', build)
        self.assertEqual(build.count("-p manifest.json"), 1)
        # Re-review 3 n2: build.out is only downloaded when the release says it is at most 1 MiB.
        self.assertIn('a.get("size", 1 << 30) <= 1048576', build)
        publish = "\n".join(job_block("lists.yml", "publish"))
        self.assertIn(r"build\.out", publish)


class FuzzSmokeCoversEveryTarget(unittest.TestCase):
    def test_fuzz_loop_names_every_bin_once(self):
        # The fuzz-smoke loop is a hand-written list; jni_check was a bin for weeks without ever running there.
        text = (WORKFLOWS / "core.yml").read_text(encoding="utf-8")
        loops = re.findall(r"^\s*for t in ([a-z0-9_ ]+); do$", text, re.M)
        self.assertEqual(len(loops), 1, loops)
        loop = loops[0].split()
        cargo = (WORKFLOWS.parent.parent / "core" / "fuzz" / "Cargo.toml").read_text(encoding="utf-8")
        bins = re.findall(r'^\[\[bin\]\]\s*\nname = "([a-z0-9_]+)"', cargo, re.M)
        self.assertTrue(bins)
        self.assertEqual(len(loop), len(set(loop)), "a target appears twice in the fuzz loop")
        self.assertEqual(sorted(loop), sorted(bins))


if __name__ == "__main__":
    unittest.main()
