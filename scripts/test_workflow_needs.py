#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Pins job dependencies of the workflows that sign something (read as text: no YAML parser, no new dependency)."""
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_gate  # noqa: E402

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
        # fetch_sources.py takes the same two files, to know which source the previous publication had.
        fetch = '--previous-manifest "$PREVIOUS" --previous-sources "$PREVIOUS_SOURCES"'
        self.assertEqual(build.count(fetch), 1)
        self.assertEqual(build.count('--previous "$') + 1, build.count('--previous-sources "$'),
                         "every --previous needs sources")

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


class CheckFormsJob(unittest.TestCase):
    """core.yml's check-forms runs the whole test of a code's forms on every push, and is red when it did not run."""
    TEST = "check::form::tests::the_forms_are_the_ones_of_the_model_in_every_text"
    STEP = "      - name: the forms of a code against their model, whole (release)"

    def script(self):
        lines = job_block("core.yml", "check-forms")
        run = lines.index("        run: |", lines.index(self.STEP))
        body = []
        for line in lines[run + 1:]:
            if line.strip() and not line.startswith(" " * 10):
                break
            body.append(line)
        return textwrap.dedent("\n".join(body))

    def run_step(self, output, code=0):
        """The step's own script, with a `cargo` that says `output` and ends with `code`."""
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "core").mkdir()
            (Path(tmp) / "said").write_text(output + "\n", encoding="utf-8")
            head = 'cargo() { printf "%%s\\n" "$@" > "%s/asked"; cat "%s/said"; return %d; }\n' % (tmp, tmp, code)
            done = subprocess.run(["bash", "-e", "-c", head + self.script()], cwd=tmp, capture_output=True, text=True,
                                  env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": tmp})
            return done.returncode, (Path(tmp) / "asked").read_text(encoding="utf-8").splitlines()

    def test_it_asks_for_the_whole_test_by_its_whole_name(self):
        code, asked = self.run_step("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out")
        self.assertEqual(0, code)
        self.assertEqual([self.TEST], [a for a in asked if "::" in a])
        for flag in ("--locked", "--release", "--ignored", "--exact"):
            self.assertIn(flag, asked)

    def test_a_test_that_did_not_run_is_red(self):
        self.assertNotEqual(0, self.run_step("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured")[0])
        self.assertNotEqual(0, self.run_step("")[0])

    def test_a_failure_of_cargo_is_red_whatever_it_said(self):
        self.assertNotEqual(0, self.run_step("test result: ok. 1 passed; 0 failed;", code=101)[0])

    def test_every_push_and_pull_request_runs_it_and_a_release_needs_it(self):
        block = job_block("core.yml", "check-forms")
        # The same condition as the core job, and nothing that lets the run be green without it.
        self.assertEqual(["    if: github.event_name != 'schedule'"], [l for l in block if re.match(r"^ +if:", l)])
        self.assertIn("    if: github.event_name != 'schedule'", job_block("core.yml", "core"))
        self.assertNotIn("continue-on-error", "\n".join(block))
        self.assertEqual(1, len([l for l in block if re.match(r"^    timeout-minutes: \d+$", l)]))
        self.assertEqual(["  push:", "    branches: ['**']"], push_trigger("core.yml"))  # no paths: never left out
        self.assertIn("  pull_request:", (WORKFLOWS / "core.yml").read_text(encoding="utf-8").splitlines())
        self.assertIn("core.yml", release_gate.REQUIRED_WORKFLOWS)

    def test_it_is_as_the_model_job(self):
        forms, model = ("\n".join(job_block("core.yml", job)) for job in ("check-forms", "check-model"))
        for part in (r"uses: .+", r"toolchain: .+"):
            self.assertEqual(re.findall(part, model), re.findall(part, forms))
        checkout = model[model.index("      - name: checkout"):model.index("      - uses:")]
        self.assertIn(checkout, forms)
        self.assertNotIn("secrets.", forms)


class LongJobs(unittest.TestCase):
    """The long tests of the engine are out of core.yml's job core, each in its own, and run when it runs."""
    SKIP = "    if: github.event_name != 'schedule'"
    ORACLE = ("no_reading_is_missed_and_no_piece_is_clean_for_every_character",
              "no_reading_is_missed_with_two_odd_characters_many")
    GATE = ("check::gate::tests::every_plain_shape_of_a_listed_name_is_danger",
            "check::gate::tests::no_code_point_glued_to_a_listed_name_gives_a_good_result")
    NET = ("check::net::tests::a_listed_name_in_every_place_is_never_a_good_result",)
    # (tests, minutes that they took on a slow runner, building them too).
    JOBS = {"check-readings": (ORACLE, 8), "check-gate": (GATE, 9), "check-net": (NET, 70)}

    def run_step(self, job, passed, code=0):
        """The last step of the job, with a `cargo` that says that so many tests passed and ends with `code`."""
        block = job_block("core.yml", job)
        body = textwrap.dedent("\n".join(l for l in block[len(block) - block[::-1].index("        run: |"):]
                                         if l.startswith(" " * 10)))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "core").mkdir()
            head = ('cargo() { printf "%%s\\n" "$@" > "%s/asked"; echo "test result: ok. %d passed; 0 failed; 0 ignored"; '
                    'return %d; }\n' % (tmp, passed, code))
            done = subprocess.run(["bash", "-e", "-c", head + body], cwd=tmp, capture_output=True, text=True,
                                  env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": tmp})
            return done.returncode, (Path(tmp) / "asked").read_text(encoding="utf-8").splitlines()

    def test_each_asks_for_its_tests_and_is_red_if_one_did_not_run(self):
        for job, (tests, _) in self.JOBS.items():
            code, asked = self.run_step(job, len(tests))
            self.assertEqual(0, code, job)
            for word in (*tests, "--locked", "--release", "--ignored", "--exact"):
                self.assertIn(word, asked, job)
            self.assertNotEqual(0, self.run_step(job, len(tests) - 1)[0], job)
            self.assertNotEqual(0, self.run_step(job, len(tests), code=101)[0], job)

    def test_each_runs_when_core_does_with_twice_its_time(self):
        core = job_block("core.yml", "core")
        for job, (_, minutes) in self.JOBS.items():
            block = job_block("core.yml", job)
            self.assertEqual([self.SKIP], [l for l in block if re.match(r"^ +if:", l)], job)
            self.assertIn(self.SKIP, core)
            text = "\n".join(block)
            for word in ("needs:", "continue-on-error", "secrets.", "permissions:"):
                self.assertNotIn(word, text, job)
            limits = re.findall(r"^    timeout-minutes: (\d+)$", text, re.M)
            self.assertEqual(1, len(limits), job)
            self.assertGreaterEqual(int(limits[0]), 2 * minutes, job)
            forms = "\n".join(job_block("core.yml", "check-forms"))
            same = forms[forms.index("    steps:"):forms.index("      # A renamed")]
            self.assertIn(same, text, job)

    def test_in_core_the_short_checks_come_before_the_tests(self):
        core = "\n".join(job_block("core.yml", "core"))
        tests = core.index("run: cd core && cargo test --locked")
        for check in ("manifest-path: core/Cargo.toml", "manifest-path: core/fuzz/Cargo.toml", "check_direct_licenses.py",
                      "third_party_licenses.py rust", "- name: heap counter stays out", "- name: test hooks stay out"):
            self.assertEqual(1, core.count(check), check)
            self.assertLess(core.index(check), tests, check)
        for long in (*self.ORACLE, *self.GATE, *self.NET):
            self.assertNotIn(long, core)


if __name__ == "__main__":
    unittest.main()
