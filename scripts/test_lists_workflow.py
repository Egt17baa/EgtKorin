#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Pins .github/workflows/lists-dry-run.yml (Plan 5c Task 0e, R-146): the dry run of lists.yml, runnable on a
working branch while lists.yml stays disabled, with no secret, no publish and nothing that leaves the run.

Read as text (no YAML parser, no new dependency, like test_workflow_needs.py). lists.yml is not changed: the dry
run copies its build steps and test_dry_run_workflow_builds_like_lists_yml fails as soon as the two diverge.
"""
import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
LISTS = "lists.yml"
DRY = "lists-dry-run.yml"

# Steps of the lists.yml build job that never run in a dry run (plan_publish: a dry run has SIGN=false and
# PUBLISH=false). They are left out of lists-dry-run.yml; every other step is copied. A new SIGN- or PUBLISH-only
# step in lists.yml fails the divergence test until someone decides here whether a dry run needs it.
NOT_IN_A_DRY_RUN = {
    "check unsigned out dir": "if: env.SIGN == 'true'",
    "upload manifest (for the sign job)": "if: env.SIGN == 'true'",
    "upload unsigned lists (for the publish job)": "if: env.PUBLISH == 'true'",
    "keep the verified previous manifest (for the publish job)": "if: env.PUBLISH == 'true'",
    "upload the verified previous manifest (for the publish job)": "if: env.PUBLISH == 'true'",
}
# The only lines in which a copied step may differ: the dry run always plans as a push, whatever started it (a
# workflow_dispatch on main included), so plan_publish answers SIGN=false and PUBLISH=false; it has no inputs.
OVERRIDES = {
    "plan": {
        "          EVENT: ${{ github.event_name }}": "          EVENT: push",
        "          INPUT_DRY_RUN: ${{ inputs.dry_run }}": "          INPUT_DRY_RUN: 'true'",
        "          ON_MAIN: ${{ github.ref == 'refs/heads/main' }}": "          ON_MAIN: 'false'",
    },
    "previous manifest": {
        "          INPUT_BOOTSTRAP: ${{ inputs.bootstrap }}": "          INPUT_BOOTSTRAP: 'false'",
    },
}
# Steps of today's dry run named by the director (§82) and the brief: present in lists.yml, so copied.
REQUIRED_DRY_STEPS = ("check data files (approved sources only)", "build korin", "plan", "previous manifest",
                      "fetch sources", "build lists", "Echap in both lists", "NOTICE covers the built lists",
                      "sign and verify (throwaway key)", "remove throwaway keys", "publish (dry run)", "summary")


def text(workflow):
    return (WORKFLOWS / workflow).read_text(encoding="utf-8")


def lines(workflow):
    return text(workflow).splitlines()


def top_jobs(workflow):
    ls = lines(workflow)
    start = ls.index("jobs:")
    return [m.group(1) for l in ls[start + 1:] for m in [re.match(r"^  ([A-Za-z0-9_-]+):\s*$", l)] if m]


def job_block(workflow, job):
    ls = lines(workflow)
    start = ls.index("  %s:" % job)
    end = next((i for i in range(start + 1, len(ls)) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", ls[i])), len(ls))
    while end > start and (not ls[end - 1].strip() or ls[end - 1].startswith("  #")):
        end -= 1  # a comment or blank line before the next job belongs to it
    return ls[start:end]


def steps(workflow, job="build"):
    """[(name, lines)] of a job's steps; comment lines at the step indent (between steps) are dropped."""
    block = job_block(workflow, job)
    start = block.index("    steps:")
    out = []
    for l in block[start + 1:]:
        if re.match(r"^      #", l) or not l.strip():
            continue
        if l.startswith("      - "):
            m = re.match(r"^      - name: (.+)$", l)
            if not m:
                raise AssertionError("every step must start with its name: %r" % l)
            out.append((m.group(1), [l]))
        elif re.match(r"^       ", l) and out:
            out[-1][1].append(l)
        else:
            break
    return out


def step_if(step_lines):
    found = [l.strip() for l in step_lines if re.match(r"^        if:", l)]
    return found[0] if found else None


def commands(workflow):
    """Every non-comment line, with shell continuations (a trailing backslash) joined."""
    out, cur = [], ""
    for l in lines(workflow):
        s = l.strip()
        if s.startswith("#"):
            continue
        cur = (cur + " " + s) if cur else s
        if cur.endswith("\\"):
            cur = cur[:-1].rstrip()
            continue
        out.append(cur)
        cur = ""
    if cur:
        out.append(cur)
    return out


def top_block(workflow, key):
    ls = lines(workflow)
    start = ls.index("%s:" % key)
    end = next(i for i in range(start + 1, len(ls)) if re.match(r"^\S", ls[i]))
    return ls[start:end]


def push_paths(workflow):
    on = top_block(workflow, "on")
    start = on.index("  push:")
    assert on[start + 1] == "    paths:", on[start + 1]
    out = []
    for l in on[start + 2:]:
        m = re.match(r"^      - '([^']+)'$", l)
        if not m:
            break
        out.append(m.group(1))
    return out


class DryRunWorkflow(unittest.TestCase):
    def assertAbsent(self, word, t):
        if word in t:
            self.fail("%r found in %s" % (word, DRY))

    def test_dry_run_workflow_has_no_secret_and_reads_only(self):
        t = text(DRY)
        self.assertAbsent("secrets.", t)
        self.assertAbsent("environment:", t)
        self.assertEqual(top_block(DRY, "permissions"), ["permissions:", "  contents: read"])
        perms = [l for l in lines(DRY) if re.match(r"^\s*permissions:", l)]
        self.assertEqual(len(perms), 2, perms)  # top level and the build job
        self.assertEqual(top_jobs(DRY), ["build"])
        block = job_block(DRY, "build")
        i = block.index("    permissions:")
        self.assertEqual(block[i + 1], "      contents: read")
        self.assertFalse(re.match(r"^      \S", block[i + 2]), block[i + 2])
        self.assertIsNone(re.search(r":\s*write\b", t), "a write permission")
        for word in ("id-token", "pull_request_target"):
            self.assertAbsent(word, t)

    def test_dry_run_workflow_has_no_sign_or_publish_job(self):
        t = text(DRY)
        self.assertEqual(top_jobs(DRY), ["build"])
        for word in ("LISTS_SIGNING_KEY", "lists.key", "download-artifact", "gh release upload", "gh release create",
                     "gh release edit", "gh release delete"):
            self.assertAbsent(word, t)
        for c in commands(DRY):
            if "manifest sign" in c:
                self.assertIn('--secret "$RUNNER_TEMP/dry.key"', c)
            if "publish_lists.py" in c:
                self.assertIn("--dry-run", c, c)
            if re.search(r"\bgh api\b", c):
                self.assertIsNone(re.search(r"(^|\s)(-X|--method|-f|-F|--field|--raw-field|--input)(\s|=)", c), c)
        # Whatever started it, plan_publish is asked about a push: never SIGN or PUBLISH.
        plan = dict(steps(DRY))["plan"]
        self.assertIn("          EVENT: push", plan)
        self.assertIn("          ON_MAIN: 'false'", plan)

    def test_dry_run_workflow_uploads_no_artifact(self):
        # Director §82: 0e runs before the source clean-up, on out-of-V1 sources without the false-positive
        # control, so nothing built here may leave the run: no artifact, cache, page or release upload, and no
        # action at all (the build job of lists.yml uses actions only to upload).
        t = text(DRY)
        for word in ("upload-artifact", "upload-pages-artifact", "upload-release-asset", "action-gh-release",
                     "actions/cache", "gh release upload", "gh release create", "uploads.github.com",
                     "--upload-file", "curl -T", "curl --upload"):
            self.assertAbsent(word, t)
        self.assertEqual([l for l in lines(DRY) if re.match(r"^\s*(- )?uses:", l)], [])

    def test_dry_run_workflow_uploads_and_prints_nothing_named(self):
        # R-143: no fp-report or entry dump is uploaded or printed. Today's dry run prints counts, file names of
        # out/ and the plan; never a downloaded source or a built list.
        t = text(DRY)
        for word in ("fp-report", "fp-local", "entries-"):
            self.assertAbsent(word, t)
        for c in commands(DRY):
            if re.search(r"(^|[|;&\s])(cat|head|tail|tee|less|more|xxd|od|hexdump|zcat|strings)\s", c):
                self.assertNotRegex(c, r"downloads|\.kfl|\.khs|prev-files|PREVIOUS_DIR", c)

    def test_dry_run_workflow_builds_like_lists_yml(self):
        lists_steps = steps(LISTS)
        dry_steps = steps(DRY)
        left_out = {n: step_if(ls) for n, ls in lists_steps if n in NOT_IN_A_DRY_RUN}
        self.assertEqual(left_out, NOT_IN_A_DRY_RUN)
        for n, ls in lists_steps:
            if n not in NOT_IN_A_DRY_RUN:
                self.assertNotIn(step_if(ls), ("if: env.SIGN == 'true'", "if: env.PUBLISH == 'true'"), n)
        expected = []
        for n, ls in lists_steps:
            if n in NOT_IN_A_DRY_RUN:
                continue
            sub = OVERRIDES.get(n, {})
            for old in sub:
                self.assertIn(old, ls, "lists.yml step %r changed: update OVERRIDES" % n)
            expected.append((n, [sub.get(l, l) for l in ls]))
        self.assertEqual([n for n, _ in dry_steps], [n for n, _ in expected])
        for (n, want), (_, got) in zip(expected, dry_steps):
            self.assertEqual(got, want, "step %r of lists-dry-run.yml differs from lists.yml" % n)
        for n in REQUIRED_DRY_STEPS:
            self.assertIn(n, [x for x, _ in dry_steps])
        # The job around the steps: same runner and korin path.
        for wanted in ("    runs-on: ubuntu-latest", "      KORIN: ${{ github.workspace }}/core/target/release/korin"):
            self.assertIn(wanted, job_block(LISTS, "build"))
            self.assertIn(wanted, job_block(DRY, "build"))

    def test_dry_run_workflow_runs_on_pushes_to_the_lists_paths(self):
        self.assertEqual(push_paths(DRY), push_paths(LISTS) + [".github/workflows/lists-dry-run.yml"])
        on = top_block(DRY, "on")
        self.assertIn("  workflow_dispatch:", on)
        self.assertFalse(any(l.startswith("  schedule:") for l in on), on)
        self.assertFalse(any("inputs:" in l for l in on), on)
        # Its own concurrency group: never lists.yml's 'publish' group nor its per-ref dry groups.
        conc = top_block(DRY, "concurrency")
        self.assertIn("  group: lists-dry-run-${{ github.ref }}", conc)


if __name__ == "__main__":
    unittest.main()
