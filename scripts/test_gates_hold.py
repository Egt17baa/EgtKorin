#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""What stops a publication stops it: no job or step goes on after a red one but those written here, the file published is
the one that was signed, and the Gradle cache belongs to one JDK."""
import hashlib
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_jdk import steps
from test_workflow_needs import WORKFLOWS, job_block, needs

ACTION = "uses: reactivecircus/android-emulator-runner@"
RELEASE = "needs.build.outputs.mode == 'release'"
DRY = "needs.build.outputs.mode == 'dry-run'"
FAILED = "${{ !cancelled() && steps.run.outcome == 'failure' }}"
AGAIN = "${{ !cancelled() && steps.run_start.outputs.again == 'true' }}"
RUN = [("start of the emulator (signed APK runs)", "if", FAILED), ("signed APK runs (API 34)", "continue-on-error", "true"),
       ("signed APK runs, second try (API 34)", "if", AGAIN)]
# Every `if:` and `continue-on-error:` of release.yml: (job or step, key, value).
RELEASE_YML = {
    "build": [("age of the bundled lists (release APK)", "continue-on-error", "${{ steps.plan.outputs.mode != 'release' }}"),
              ("licences and sources of the bundled lists", "continue-on-error", "${{ steps.plan.outputs.mode != 'release' }}"),
              ("upload the licences and sources of the bundled lists", "if", "steps.lists.outcome == 'success'")],
    "gate": [("release gate", "continue-on-error", "${{ needs.build.outputs.mode != 'release' }}")],
    "sign": [("", "if", RELEASE), ("delete keystore", "if", "always()")],
    "verify-signed": [("", "if", RELEASE)],
    "sign-dry-run": [("", "if", DRY), ("delete throwaway keystore", "if", "always()")],
    "verify-signed-dry-run": [("", "if", DRY), ("summary", "if", "always()")],
    "run-signed": [("", "if", RELEASE)] + RUN,
    "run-signed-dry-run": [("", "if", DRY)] + RUN,
    "publish": [("", "if", RELEASE)],
}
# The jobs of android.yml that go on after another one failed: their result is their own.
ANDROID_JOBS = {
    "build": "${{ !cancelled() }}", "reproducible": "${{ !cancelled() }}", "emulator": "${{ !cancelled() }}",
    "prueba": "${{ !cancelled() }}", "overdue": "${{ !cancelled() && needs.build.result == 'success' }}",
    "small-memory": "${{ !cancelled() && needs.build.result == 'success' }}",
    "phone-files": "${{ github.event_name == 'workflow_dispatch' && !inputs.provider_death_at }}",
    "prueba-sign-main": "github.event_name == 'push' && github.ref == 'refs/heads/main'",
    "prueba-sign-throwaway": "${{ !(github.event_name == 'push' && github.ref == 'refs/heads/main') }}",
}
OLD, NEW = "1" * 64, "2" * 64
KEY = re.compile(r"^(?:    |      - |        )(if|continue-on-error):\s*(.*)$")


def jobs(workflow):
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    return re.findall(r"^  ([a-z][\w-]*):$", text[text.index("\njobs:\n"):], re.M)


def conditions(block):
    """[(step name, or "" for the job itself, key, value)] of a job."""
    found, name = [], ""
    for line in block:
        if line.startswith("      - "):
            name = line.split("name: ", 1)[1] if "name: " in line else line.strip()
        m = KEY.match(line)
        if m:
            found.append(("" if re.match(r"    \S", line) else name, m[1], m[2]))
    return found


class Gates(unittest.TestCase):
    def test_release_yml_goes_on_after_a_red_only_where_it_is_written_here(self):
        self.assertEqual(set(RELEASE_YML), set(jobs("release.yml")))
        for job, expected in RELEASE_YML.items():
            self.assertEqual(sorted(expected), sorted(conditions(job_block("release.yml", job))), job)

    def test_publish_waits_for_every_gate(self):
        self.assertEqual({"build", "gate", "sign", "verify-signed", "run-signed"}, needs(job_block("release.yml", "publish")))

    def test_in_android_yml_only_the_first_try_of_an_emulator_goes_on(self):
        for job in jobs("android.yml"):
            block = job_block("android.yml", job)
            own = [c[1:] for c in conditions(block) if c[0] == ""]
            self.assertEqual([("if", ANDROID_JOBS[job])] if job in ANDROID_JOBS else [], own, job)
            for step in steps(block):
                for name, key, value in conditions(step):
                    if key == "continue-on-error":
                        self.assertEqual("true", value)
                        self.assertTrue(any(ACTION in l for l in step), (job, name))

    def test_the_fixed_test_key_signs_only_what_runs(self):
        self.assertEqual({"prueba", "build", "emulator", "reproducible", "prueba-run"},
                         needs(job_block("android.yml", "prueba-sign-main")))


class NothingSwallowed(unittest.TestCase):
    """A check that fails stops its step: no `|| true` and the like after it."""

    CHECKS = re.compile(r"(?:check_[a-z_]+|release_gate|artifact_sum)\.(?:py|sh)\b")
    # Where a check has to fail: (workflow, what the command has).
    ASKED = {("release.yml", "if python3 scripts/check_apk_cert.py")}

    @staticmethod
    def commands(text):
        """The lines of a workflow without comments, each with its continuation lines."""
        lines = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
        return re.sub(r"\\\n\s*", "", "\n".join(lines)).splitlines()

    def problems(self, workflow, text):
        bad = [c for c in self.commands(text) if workflow != "core.yml"
               and re.search(r"\|\|\s*(true\b|:|exit 0|echo)|set \+e\b|set \+o", c)]
        for c in self.commands(text):
            m = self.CHECKS.search(c)
            if not m or any(w == workflow and has in c for w, has in self.ASKED) or c.strip().startswith(("- ", "key:", "name:")):
                continue
            before, after = c[:m.start()], c[m.end():]
            if re.search(r"\|\||;|&|(?<![<>])\|", re.sub(r'\$\{\{.*?\}\}|\$\([^()]*\)|"[^"]*"', "", after)) \
                    or re.search(r"(^|\s)(if|!|while|until)\s", before):
                bad.append(c)
        return bad

    def test_no_check_is_swallowed(self):
        for workflow in ("release.yml", "verification-metadata.yml", "core.yml"):
            text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
            self.assertEqual([], self.problems(workflow, text), workflow)
            for m in {m[0] for c in self.commands(text) for m in [self.CHECKS.search(c)] if m}:
                for tail in (" || true", " || :", "; true", " || echo red", " | cat", " &"):
                    at = next(i for i, l in enumerate(text.splitlines()) if m in l and not l.lstrip().startswith("#")
                              and "if python3" not in l and "$(" not in l and not l.lstrip().startswith(("- ", "key:")))
                    lines = text.splitlines()
                    lines[at] = lines[at].removesuffix(" \\") + tail
                    self.assertNotEqual([], self.problems(workflow, "\n".join(lines)), (workflow, m, tail))

    def test_set_plus_e_is_seen(self):
        self.assertNotEqual([], self.problems("release.yml", "          set +e"))


class SameFile(unittest.TestCase):
    """The artifact carries its own sum: the one that counts goes from job to job, outside of it."""

    def check(self, job, signer):
        block = ["\n".join(s) for s in steps(job_block("release.yml", job))]
        at = [i for i, s in enumerate(block) if "name: the APK is the one that was signed" in s]
        self.assertEqual(1, len(at), job)
        step = block[at[0]]
        self.assertIn("          SIGNED: ${{ needs.%s.outputs.apk_sha256 }}" % signer, step)
        self.assertIn("name: app-release-signed", block[at[0] - 1], "checked right after it comes")
        self.assertIn(signer, needs(job_block("release.yml", job)))
        return step.split("        run: |\n", 1)[1]

    def test_every_job_compares_with_the_sum_of_the_one_that_signed(self):
        said = {self.check(job, signer + dry) for dry in ("", "-dry-run") for signer in ("sign",)
                for job in ("verify-signed" + dry, "run-signed" + dry) + (("publish",) if not dry else ())}
        self.assertEqual(1, len(said))
        for signer in ("sign", "sign-dry-run"):
            block = job_block("release.yml", signer)
            self.assertIn("      apk_sha256: ${{ steps.sum.outputs.apk_sha256 }}", block)
            text = "\n".join(block)
            self.assertLess(text.index("check_apk_cert.py"), text.index("        id: sum"))

    def run_step(self, signed, apk=b"signed", extra=False):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "signed"
            folder.mkdir()
            (folder / "EgtKorin-1.2.3.apk").write_bytes(apk)
            (folder / "EgtKorin-1.2.3.apk.sha256").write_text("%s  EgtKorin-1.2.3.apk\n" % hashlib.sha256(apk).hexdigest())
            if extra:
                (folder / "other.apk").write_bytes(apk)
            return subprocess.run(["bash", "-e", "-c", self.check("publish", "sign")], capture_output=True, text=True,
                                  env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": d, "SIGNED": signed,
                                       "VERSION_NAME": "1.2.3"}).returncode

    def test_another_file_or_no_sum_is_red(self):
        good = hashlib.sha256(b"signed").hexdigest()
        self.assertEqual(0, self.run_step(good))
        self.assertNotEqual(0, self.run_step(good, apk=b"other"))
        self.assertNotEqual(0, self.run_step(good, extra=True))
        for none in ("", "0" * 64, good[:-1]):
            self.assertNotEqual(0, self.run_step(none), none)


class SameSource(unittest.TestCase):
    """The source and the licence texts that go next to the APK are those of the commit that was built."""

    NAME = "EgtKorin-1.2.3-source.tar.gz"

    def step(self):
        block = ["\n".join(s) for s in steps(job_block("release.yml", "publish"))]
        at = [i for i, s in enumerate(block) if "name: the source is the one that was built" in s]
        self.assertEqual(1, len(at))
        self.assertIn("          SOURCE: ${{ needs.build.outputs.source_sha256 }}", block[at[0]])
        self.assertIn("name: release-source", block[at[0] - 1], "checked right after it comes")
        self.assertLess(at[0], next(i for i, s in enumerate(block) if "gh release create" in s and "run: |" in s))
        return block[at[0]].split("        run: |\n", 1)[1]

    def test_the_sum_leaves_the_job_that_made_it(self):
        block = job_block("release.yml", "build")
        self.assertIn("      source_sha256: ${{ steps.source.outputs.source_sha256 }}", block)
        made = "\n".join(next(s for s in steps(block) if "        id: source" in s))
        self.assertLess(made.index("git archive"), made.index('>> "$GITHUB_OUTPUT"'))

    def run_step(self, built=None, change=(), remove=(), resum=False):
        with tempfile.TemporaryDirectory() as d:
            folder, tree = Path(d) / "source", Path(d) / "tree"
            folder.mkdir(), tree.mkdir()
            files = {self.NAME: b"source", "LICENSE.txt": b"licence\n", "NOTICE.txt": b"notice\n"}
            (tree / "LICENSE").write_bytes(files["LICENSE.txt"])
            (tree / "NOTICE").write_bytes(files["NOTICE.txt"])
            files[self.NAME + ".sha256"] = b"%s  %s\n" % (hashlib.sha256(b"source").hexdigest().encode(), self.NAME.encode())
            files.update(change)
            if resum:
                files[self.NAME + ".sha256"] = b"%s  %s\n" % (hashlib.sha256(files[self.NAME]).hexdigest().encode(),
                                                             self.NAME.encode())
            for name, data in files.items():
                if name not in remove:
                    (folder / name).write_bytes(data)
            return subprocess.run(["bash", "-e", "-c", self.step()], capture_output=True, text=True, cwd=tree,
                                  env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": d, "GITHUB_WORKSPACE": str(tree),
                                       "SOURCE": hashlib.sha256(b"source").hexdigest() if built is None else built,
                                       "VERSION_NAME": "1.2.3"}).returncode

    def test_another_source_or_another_licence_text_is_red(self):
        self.assertEqual(0, self.run_step())
        self.assertNotEqual(0, self.run_step(change={self.NAME: b"other"}, resum=True))
        self.assertNotEqual(0, self.run_step(change={self.NAME + ".sha256": b"0" * 64 + b"  " + self.NAME.encode() + b"\n"}))
        self.assertNotEqual(0, self.run_step(change={"extra.txt": b"x"}))
        licence = b"%s  LICENSE.txt\n" % hashlib.sha256(b"licence\n").hexdigest().encode()
        self.assertNotEqual(0, self.run_step(change={self.NAME + ".sha256": licence}), "the sum of another file")
        for name in ("LICENSE.txt", "NOTICE.txt"):
            self.assertNotEqual(0, self.run_step(change={name: b"notice."}), name)
            self.assertNotEqual(0, self.run_step(remove=[name]), name)
        for none in ("", "0" * 64):
            self.assertNotEqual(0, self.run_step(built=none), none)


class Signatures(unittest.TestCase):
    """The signatures of the dependencies: looked at in every run, and verified before new metadata is given out."""

    def test_every_run_looks_at_the_table(self):
        block = job_block("core.yml", "scripts")
        step = next(s for s in steps(block) if "check_dependency_signatures.py check" in "\n".join(s))
        self.assertEqual("        run: python3 scripts/check_dependency_signatures.py check", step[1])
        self.assertEqual(2, len(step), "nothing lets it be skipped")

    def base_job(self):
        found = steps(job_block("core.yml", "signatures"))
        return found, "\n".join(next(s for s in found if "name: the same rows, made again" in "\n".join(s))).split("        run: |\n", 1)[1]

    def test_every_run_makes_again_the_rows_since_a_reviewed_commit(self):
        block = job_block("core.yml", "signatures")
        self.assertEqual([], [c for c in conditions(block) if c != ("", "if", "github.event_name != 'schedule'")])
        self.assertEqual(1, len([l for l in block if re.fullmatch(r"      SIGNATURES_BASE: [0-9a-f]{64}", l)]))
        order = ["\n".join(s) for s in self.base_job()[0]]
        self.assertLess(next(i for i, s in enumerate(order) if "check_dependency_signatures.py news" in s),
                        next(i for i, s in enumerate(order) if "verify --write" in s), "what is new is said also when red")

    def run_base(self, base, python=None):
        """The step with a git that gives `base` as the table of the base commit."""
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "base").write_text(base, encoding="utf-8")
            (Path(d) / "git").write_text('#!/bin/sh\n[ "$*" = "show B:android/gradle/dependency-signatures.txt" ] && cat "%s/base"\n' % d)
            (Path(d) / "git").chmod(0o755)
            if python:
                (Path(d) / "python3").write_text("#!/bin/sh\n" + python)
                (Path(d) / "python3").chmod(0o755)
            return subprocess.run(["bash", "-e", "-c", self.base_job()[1]], capture_output=True, text=True, cwd=WORKFLOWS.parent.parent,
                                  env={"PATH": "%s:%s" % (d, os.environ["PATH"]), "RUNNER_TEMP": d, "SIGNATURES_BASE": "B",
                                       "https_proxy": "http://127.0.0.1:9"})

    def test_the_rows_have_to_be_the_same(self):
        table = (WORKFLOWS.parent.parent / "android/gradle/dependency-signatures.txt").read_text(encoding="utf-8")
        done = self.run_base(table)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("to verify: 0 of", done.stdout)
        # What verify found is another row than the one written here, or it failed.
        self.assertNotEqual(0, self.run_base(table, 'echo "a:b:1 K D" >> "$RUNNER_TEMP/rows.txt"\n').returncode)
        self.assertNotEqual(0, self.run_base(table, "exit 1\n").returncode)

    def test_the_rows_start_from_the_table_of_the_reviewed_commit(self):
        # `verify` that adds nothing leaves the table it was given: that of the base, and it is not the one of the tree.
        table = (WORKFLOWS.parent.parent / "android/gradle/dependency-signatures.txt").read_text(encoding="utf-8")
        self.assertNotEqual(0, self.run_base(table + "a:b:1 K D\n", "exit 0\n").returncode)
        self.assertNotEqual(0, self.run_base("", "exit 0\n").returncode)
        self.assertEqual(0, self.run_base(table, "exit 0\n").returncode)

    def moved_step(self):
        order = ["\n".join(s) for s in self.base_job()[0]]
        at = [i for i, s in enumerate(order) if "name: the reviewed commit is the one of main, or its table is made again" in s]
        self.assertEqual(1, len(at))
        self.assertLess(at[0], next(i for i, s in enumerate(order) if "name: the same rows, made again" in s))
        self.assertNotIn("        if:", order[at[0]])
        return order[at[0]].split("        run: |\n", 1)[1]

    def run_moved(self, was, verify="exit 0\n", old="old rows\n", new="old rows\n"):
        """(exit code, summary, calls of python3) of the step: main had the base `was`, and this tree has N."""
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            shown = {"refs/reviewed/before:.github/workflows/core.yml": was,
                     "%s:android/gradle/dependency-signatures.txt" % OLD: old,
                     "%s:android/gradle/dependency-signatures.txt" % NEW: new,
                     "%s:android/gradle/dependency-keys.toml" % NEW: "keys of the new base\n",
                     "%s:android/gradle/verification-metadata.xml" % NEW: "metadata of the new base\n"}
            for i, (name, text) in enumerate(shown.items()):
                (repo / str(i)).write_text(text, encoding="utf-8")
            (repo / "git").write_text("#!/bin/sh\ncase \"$*\" in\n" + "".join(
                '"show %s") cat "%s/%d";;\n' % (name, d, i) for i, name in enumerate(shown)) + "*) exit 9;;\nesac\n")
            (repo / "python3").write_text('#!/bin/sh\necho "$*" >> "%s/calls"\n%s' % (d, verify))
            for name in ("git", "python3"):
                (repo / name).chmod(0o755)
            done = subprocess.run(["bash", "-e", "-c", self.moved_step()], capture_output=True, text=True, cwd=d,
                                  env={"PATH": "%s:/usr/bin:/bin" % d, "RUNNER_TEMP": d, "SIGNATURES_BASE": NEW,
                                       "GITHUB_STEP_SUMMARY": str(repo / "summary")})
            read = lambda n: (repo / n).read_text() if (repo / n).exists() else ""
            return done.returncode, read("summary"), read("calls")

    def test_a_reviewed_commit_that_moves_is_said_and_its_table_is_made_again(self):
        line = "      SIGNATURES_BASE: %s\n"
        self.assertEqual((0, "", ""), self.run_moved(line % NEW), "nothing to say while it does not move")
        code, said, calls = self.run_moved(line % OLD)
        self.assertEqual(0, code)
        self.assertIn(OLD, said)
        self.assertIn(NEW, said)
        self.assertRegex(calls, r"^scripts/check_dependency_signatures\.py verify --write --rows \S+ --metadata \S+ --keys \S+\n$")
        # A table of the new commit that is not the one that comes out, or that could not be made.
        self.assertNotEqual(0, self.run_moved(line % OLD, new="old rows\na row by hand\n")[0])
        self.assertNotEqual(0, self.run_moved(line % OLD, verify="exit 1\n")[0])

    def test_the_first_reviewed_commit_is_said(self):
        for was in ("name: core\n", "      SIGNATURES_BASE: main\n"):
            code, said, calls = self.run_moved(was)
            self.assertEqual((0, ""), (code, calls))
            self.assertIn(NEW, said)

    def test_what_main_had_is_fetched(self):
        block = job_block("core.yml", "signatures")
        self.assertIn("          BEFORE: ${{ github.ref == 'refs/heads/main' && github.event.before || 'refs/heads/main' }}", block)
        checkout = "\n".join(self.base_job()[0][0])
        self.assertIn('fetch -q --depth=1 origin "+$BEFORE:refs/reviewed/before"', checkout)

    def test_new_metadata_is_given_out_only_with_its_signatures(self):
        found = steps(job_block("verification-metadata.yml", "regenerate"))
        at = {name: next(i for i, s in enumerate(found) if text in "\n".join(s)) for name, text in (
            ("sums", "name: no pinned sha256 changed"), ("signatures", "check_dependency_signatures.py verify --write"),
            ("upload", "id: upload-metadata"))}
        self.assertEqual(["sums", "signatures", "upload"], sorted(at, key=at.get))
        self.assertEqual(2, len(found[at["signatures"]]))
        self.assertIn("        if: success()", found[at["upload"]])
        self.assertIn("android/gradle/dependency-signatures.txt", "\n".join(found[at["upload"]]))


class Cache(unittest.TestCase):
    def test_the_gradle_cache_is_of_one_jdk(self):
        block = job_block("android.yml", "gradle-deps")
        key = "\n".join(next(s for s in steps(block) if "        id: key" in s))
        self.assertIn("'android/sdk-versions.properties'", key)


class Older(unittest.TestCase):
    def test_the_older_commit_is_an_ancestor_and_its_gradle_has_no_token(self):
        step = "\n".join(next(s for s in steps(job_block("android.yml", "prueba")) if "git worktree add" in "\n".join(s)))
        order = [step.index(x) for x in ('/compare/$OLD...$GITHUB_SHA', 'git worktree add', 'unset TOKEN AUTH',
                                         './gradlew')]
        self.assertEqual(sorted(order), order)
        self.assertIn('[ "$status" = ahead ] ||', step)
        self.assertIn("    timeout-minutes: ${{ inputs.update_from && 180 || 90 }}", job_block("android.yml", "prueba"))


if __name__ == "__main__":
    unittest.main()
