#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Pins .github/workflows/lists-dry-run.yml (Plan 5c Task 0e): the dry run of lists.yml, runnable on a
working branch while lists.yml stays disabled, with no secret, no publish and nothing that leaves the run.

Read as text (no YAML parser, no new dependency, like test_workflow_needs.py). lists.yml is not changed: the dry
run copies its build steps and test_dry_run_workflow_builds_like_lists_yml fails as soon as the two diverge.
"""
import os
import re
import subprocess
import tempfile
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
    "sum of the manifest": "if: env.SIGN == 'true'",
    "keep the verified previous manifest (for the publish job)": "if: env.PUBLISH == 'true'",
    "upload the verified previous manifest (for the publish job)": "if: env.PUBLISH == 'true'",
    "sum of the unsigned lists": "if: env.PUBLISH == 'true'",
    "sum of the previous manifest": "if: env.PUBLISH == 'true'",
    # Plan 5c Task 18: the licence watch's state is kept in the Actions cache by the daily build
    # and the weekly watch only; a dry run uses no action and nothing leaves it, so its state is always missing
    # (every source never checked, test_licence_watch.test_lost_state_and_failed_check_holds_today).
    "restore licence state": None,
    "save licence state": "if: github.ref == 'refs/heads/main'",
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
# What counts as reading or printing a file, for the allowlist: shell readers and filters, interpreters, `$(<f)`,
# `read` (as in `while read … < file`), `mapfile`/`readarray`, `curl`/`wget`, `gh api`, `gh release download` to
# stdout (`-O -`, `--output -`), `gzip -dc`/`zcat`, `tar` extracting to stdout (`-O`, `-xO`, `--to-stdout`), any
# write to `/dev/stdout`, `/dev/stderr` or `/dev/fd/`, and Python's open/read idioms and its print and write calls.
# This guard is a PATTERN LIST, not a proof: a command that writes file content to the log in a form it does not
# list (for example `echo`/`printf` of a variable, or a tool not named here) passes it. Checking that no command
# prints a downloaded entry, a built list or an fp-report line stays a review item for every change to lists.yml
# and lists-dry-run.yml.
FILE_READER = re.compile(
    r"(^|[\s|;&(`$])(cat|tac|head|tail|tee|less|more|nl|xxd|od|hexdump|zcat|zless|gunzip|strings|sed|awk|grep|egrep"
    r"|fgrep|cut|tr|sort|uniq|column|paste|diff|cmp|wc|base64|jq|ls|find|stat|dd|xargs|python|python3|perl|ruby|node"
    r"|sh|bash|read|mapfile|readarray|curl|wget)\b|\$\(<|\bopen\(|read_text|read_bytes|\.read\(|readlines|readline"
    r"|\bprint\(|sys\.std(out|err)\.write|\bgh\s+release\s+download\b.*\s(-O|--output)(\s+|=)-(\s|$)"
    r"|\bgh\s+api\b|\bgzip\b|\btar\b.*(\s-[A-Za-z]*O|--to-stdout)|/dev/(stdout|stderr|fd/)")
# Every command of lists-dry-run.yml that reads or prints a file, reviewed so that none names a domain (step, command).
# Change one only after checking it prints no downloaded entry, built list or fp-report line.
# Counsel's T-HOLD-LOG for each `held <id>` line of build.out, in the run summary.
SUMMARY_HELD = ("sed -nE 's/^held ([a-z0-9-]{1,32})$/%s/p' \"$RUNNER_TEMP/build.out\" >> \"$GITHUB_STEP_SUMMARY\""
                % ("source \\1: not used in this publication (project publication rules; not an assessment of the "
                   "source or its data)"))

FILE_READERS = [
    ('checkout (sha256 repository)',
     'AUTH=$(printf \'x-access-token:%s\' "$TOKEN" | base64 -w0)'),
    ('check data files (approved sources only)',
     'python3 -m unittest scripts/test_data_files.py >"$log" 2>&1 || status=$?'),
    ('check data files (approved sources only)',
     'cat "$log"'),
    ('check data files (approved sources only)',
     'if ! grep -Eq \'^Ran [1-9][0-9]* tests?\' "$log"; then'),
    ('plan',
     'python3 -I scripts/plan_publish.py plan --event "$EVENT" --on-main "$ON_MAIN" --has-pub "$has_pub" --dry-run "${INPUT_DRY_RUN:-}" > "$RUNNER_TEMP/plan.env"'),
    ('plan',
     'cat "$RUNNER_TEMP/plan.env"'),
    ('plan',
     'cat "$RUNNER_TEMP/plan.env" >> "$GITHUB_ENV"'),
    ('plan',
     'sed -n \'s/^SIGN=/sign=/p; s/^PUBLISH=/publish=/p\' "$RUNNER_TEMP/plan.env" >> "$GITHUB_OUTPUT"'),
    ('previous manifest',
     'if gh api "repos/$REPO/releases/tags/lists-current" >"$RUNNER_TEMP/rel.json" 2>"$RUNNER_TEMP/rel.err"; then'),
    ('previous manifest',
     'state=$(python3 -I -c \'import json,sys; sys.path.insert(0, sys.argv[2]); from publish_lists import release_state; print(release_state(a["name"] for a in json.load(open(sys.argv[1])).get("assets", [])))\' "$RUNNER_TEMP/rel.json" "$PWD/scripts")'),
    ('previous manifest',
     'elif grep -q \'HTTP 404\' "$RUNNER_TEMP/rel.err"; then'),
    ('previous manifest',
     'if [ "$state" != none ] && python3 -I -c \'import json,sys; sys.exit(0 if any(a.get("name") == "manifest.json" and a.get("state") == "uploaded" for a in json.load(open(sys.argv[1])).get("assets", [])) else 1)\' "$RUNNER_TEMP/rel.json"; then'),
    ('previous manifest',
     'expected=$(sha256sum "$live/manifest.json" | cut -d\' \' -f1)'),
    # Plan 5c Task FP-2: reads the release's asset list (names, states and sizes), prints nothing.
    ('previous manifest',
     'if [ "$state" != none ] && python3 -I -c \'import json,sys; sys.exit(0 if any(a.get("name") == "source-counts.json" and a.get("state") == "uploaded" and a.get("size", 1 << 30) <= 1048576 for a in json.load(open(sys.argv[1])).get("assets", [])) else 1)\' "$RUNNER_TEMP/rel.json"; then'),
    ('previous manifest',
     'decision=$(python3 -I scripts/plan_publish.py baseline --state "$1" --event "$EVENT" --publish "$PUBLISH" --bootstrap "${INPUT_BOOTSTRAP:-}")'),
    ('previous manifest',
     'case "$(printf \'%s\\n\' "$decision" | tail -n 1)" in'),
    ('previous manifest',
     'msg=$(printf \'%s\\n\' "$decision" | head -n 1)'),
    ('previous manifest',
     'if python3 -I -c \'import json,sys; sys.exit(0 if any(a.get("name") == "build.out" and a.get("state") == "uploaded" and a.get("size", 1 << 30) <= 1048576 for a in json.load(open(sys.argv[1])).get("assets", [])) else 1)\' "$RUNNER_TEMP/rel.json"; then'),
    ('previous manifest',
     'python3 -I scripts/plan_publish.py sources --build-out "$prev/build.out" --manifest "$prev/manifest.json" --out "$prev/sources.txt" > "$RUNNER_TEMP/sources.msg" || rc=$?'),
    ('previous manifest',
     '3) echo "build.out unusable: $(cat "$RUNNER_TEMP/sources.msg")"; decide nosources'),
    ('previous manifest',
     'if names=$(python3 -I - "$prev/manifest.json" "$RUNNER_TEMP/rel.json" <<\'PY\''),
    ('previous manifest',
     'm = load_manifest(Path(sys.argv[1]).read_bytes())'),
    ('previous manifest',
     'assets = {a.get("name"): a for a in json.load(open(sys.argv[2])).get("assets", [])}'),
    ('previous manifest',
     'print(name)'),
    # Plan 5c Task FP-2: prints, for each danger source, its id and upstream date; never an entry. Step 6: for the
    # popularity source, its size and data month only, never a row; the path and month go to $GITHUB_ENV.
    ('fetch sources',
     'python3 scripts/fetch_sources.py --sources data/sources.json --out "$RUNNER_TEMP/downloads" --upstream-out "$RUNNER_TEMP/upstream.json" --holds-out "$RUNNER_TEMP/holds.txt" --popularity-env "$GITHUB_ENV" ${PREVIOUS_COUNTS:+--previous-counts "$PREVIOUS_COUNTS"} ${PREVIOUS:+--previous-manifest "$PREVIOUS" --previous-sources "$PREVIOUS_SOURCES"}'),
    # Plan 5c Task FP-3: the holds of the fetch (ids and reasons, written by fetch_sources.py) become --hold arguments;
    # nothing is printed.
    ('build lists',
     'while IFS= read -r h; do holds+=(--hold "$h"); done < "$RUNNER_TEMP/holds.txt"'),
    # Plan 5c Task FP-4: reads the live release and the day's references; prints (and writes to the summary) only
    # «live-release …» lines: kind, rule and the first 12 hex of a name's SHA-256, never a name.
    # Plan 5c Task 18: fetches the licence documents and prints (and writes to the summary) only totals and a warning
    # of totals (no id, no reason: counsel's T-HOLD (a)); the holds go to holds.txt, which nothing prints
    # (test_licence_watch.test_ci_output_names_no_source_nor_reason).
    ('licence watch',
     'python3 -I scripts/licence_watch.py gate --sources data/sources.json --prints docs/legal/huellas-de-licencias.json --holds-out "$RUNNER_TEMP/holds.txt" --previous-check "$HOME/licence-state/licence-check.json" --check-out "$HOME/licence-state/licence-check.json" --summary "$GITHUB_STEP_SUMMARY" --publish "$PUBLISH"'),
    ('live release check',
     'python3 -I scripts/check_live_release.py check --release-dir "$live" --psl "$RUNNER_TEMP/downloads/publicsuffix-list" --never-block data/never-block.txt --brands data/marcas.json --tenancy data/plataformas-multiusuario.txt --hosting data/alojamientos.txt --out "$RUNNER_TEMP/live-release.txt" --summary "$GITHUB_STEP_SUMMARY" --popularity "$POPULARITY" --popularity-top 1000000'),
    # The names of the release files it may need, into a variable; and the report and the manifest of what is published.
    # Neither prints anything but the kind of error.
    ('files of the lists that may be kept',
     'names=$(python3 -I scripts/carry_lists.py names --sources data/sources.json --holds "$RUNNER_TEMP/holds.txt" --release "$RUNNER_TEMP/rel.json" "${before[@]}")'),
    ('build lists',
     'python3 -I scripts/carry_lists.py apply --root . --sources data/sources.json --holds "$RUNNER_TEMP/holds.txt" --out "$out" --dump "$RUNNER_TEMP/fp-dump" --report "$RUNNER_TEMP/build.out" --upstream "$RUNNER_TEMP/upstream.json" --kept "$RUNNER_TEMP/kept" --psl "$RUNNER_TEMP/downloads/publicsuffix-list" --never-block data/never-block.txt --brands data/marcas.json --tenancy data/plataformas-multiusuario.txt --hosting data/alojamientos.txt --popularity "$POPULARITY" --popularity-top 1000000 "${before[@]}"'),
    ('build lists',
     'cat "$RUNNER_TEMP/build.out"'),
    # Plan 5c Task FP-3: the summary gets the control's totals and holds: korin prints ids, kinds and counts on
    # those lines, never a name (ci_output_of_fp_control_names_no_domain) nor a reason; each `held <id>` becomes
    # counsel's T-HOLD-LOG line (test_summary_names_held_sources_with_counsels_line).
    ('build lists',
     'grep -E \'^(fp|fp-guard|kind_withheld|growth-baseline) \' "$RUNNER_TEMP/build.out" >> "$GITHUB_STEP_SUMMARY" || true'),
    ('build lists',
     SUMMARY_HELD),
    ('build lists',
     'echo "::error::$(python3 -I scripts/plan_publish.py build-exit --rc "$rc")"'),
    ('build lists',
     'python3 -I scripts/plan_publish.py stamp --report "$RUNNER_TEMP/build.out" --manifest "$out/manifest.json" --out "$out/build.out"'),
    ('build lists',
     'ls -l "$out"'),
    # Kinds and sizes of the lists published and built.
    ('against the last publication',
     'python3 -I scripts/plan_publish.py compare --last "$LAST_MANIFEST" --manifest "$RUNNER_TEMP/out/manifest.json" | tee -a "$GITHUB_STEP_SUMMARY"'),
    # Plan 5c Task FP-4: the exit gate reads the dumps of korin (outside out/) and prints only kind, rule and truncated
    # SHA-256 per problem, a missing must-have shortener by name, the kind of a missing or unexpected dump (it reads
    # the kinds of out/manifest.json, review of FP-4 I-2), and its totals; the notes step prints a count.
    ('false-positive exit gate',
     'python3 -I scripts/cross_check_sources.py gate --dump "$RUNNER_TEMP/fp-dump" --manifest "$RUNNER_TEMP/out/manifest.json" --psl "$RUNNER_TEMP/downloads/publicsuffix-list" --never-block data/never-block.txt --brands data/marcas.json --tenancy data/plataformas-multiusuario.txt --exact-user-content data/alojamientos-exactos.txt --restricted data/sufijos-restringidos.txt --false-positives data/falsos-positivos.txt --ads-trackers-exceptions data/excepciones-anuncios-rastreo.txt --popularity "$POPULARITY" --popularity-top 1000000 | tee -a "$GITHUB_STEP_SUMMARY"'),
    ('false-positive exit gate',
     'python3 -I scripts/check_live_release.py notes --hits "$RUNNER_TEMP/live-release.txt" --build-out "$RUNNER_TEMP/out/build.out"'),
    # It also reads the source's download, its filter and the built list, to look for an excluded app in it; it prints
    # ids and counts, never a value nor a name.
    ('Echap source',
     'python3 -I scripts/check_echap.py --sources data/sources.json --manifest "$RUNNER_TEMP/out/manifest.json" --build-out "$RUNNER_TEMP/build.out" --downloads "$RUNNER_TEMP/downloads" --notice NOTICE --public-test-certificates data/certificados-publicos-de-prueba.txt --publish "$PUBLISH"'),
    ('NOTICE covers the built lists',
     'python3 -I scripts/check_notice_covers.py --manifest "$RUNNER_TEMP/out/manifest.json" --notice NOTICE'),
    # Plan 5c Task 13: prints the name, entry count and file count of each source asset; never an entry.
    ('source assets of copyleft lists',
     'python3 scripts/publish_lists.py sources --dir "$RUNNER_TEMP/out" --downloads "$RUNNER_TEMP/downloads" --sources data/sources.json --own data/lists --korin-version "$("$KORIN" --version)" --commit "$GITHUB_SHA"'),
    ('publish (dry run)',
     'python3 scripts/publish_lists.py --repo "${{ github.repository }}" --dir "$RUNNER_TEMP/out" --dry-run --expect-live "$EXPECTED_LIVE" ${PREVIOUS:+--previous-manifest "$PREVIOUS"} | tee "$RUNNER_TEMP/publish.log"'),
    # Three lines: how many lists are of today, kept (with their date) and withheld; kinds only, never why.
    ('summary',
     'python3 -I scripts/carry_lists.py count --manifest "$RUNNER_TEMP/out/manifest.json"'),
    ('summary',
     'grep -Fx "old list files kept: no previous manifest verified in this run" "$RUNNER_TEMP/publish.log" | sed \'s/^/- Publish (dry run): /\' || true'),
    ('summary',
     'grep \'^source \' "$RUNNER_TEMP/build.out" | sed \'s/^/  - /\' || true'),
]
# The one step lists-dry-run.yml has and lists.yml does not, last in the job (review M4): plan_publish is always asked
# about a push, so the summary's «Reason» says push; this line gives the real trigger, through env (never inlined).
DRY_ONLY_STEPS = {
    "trigger (summary)": [
        "      - name: trigger (summary)",
        "        if: always()",
        "        env:",
        "          TRIGGER: ${{ github.event_name }}",
        "        run: |",
        "          echo \"- Trigger: $TRIGGER (plan_publish is always asked about a push here, so the reason above says push)\" >> \"$GITHUB_STEP_SUMMARY\"",
    ],
}
# Workflow-level keys not compared between the two files (review I1); every other top-level key (env, defaults,
# permissions, run-name, ...) must be the same block in both, or absent from both.
TOP_LEVEL_NOT_COMPARED = {
    "name": "each workflow has its own name",
    "on": "pinned exactly by test_dry_run_workflow_triggers_are_exactly_push_and_dispatch",
    "concurrency": "lists.yml serialises every run on main in the 'publish' group; both values are pinned below",
    "jobs": "compared job by job",
}
LISTS_CONCURRENCY = [
    "concurrency:",
    "  group: lists-${{ (github.event_name == 'push' || github.ref != 'refs/heads/main') && format('dry-{0}', github.ref) || 'publish' }}",
    "  cancel-in-progress: false",
]
DRY_CONCURRENCY = [
    "concurrency:",
    "  group: lists-dry-run-${{ github.ref }}",
    "  cancel-in-progress: true",
]
# Jobs of lists.yml with no counterpart: they hold the signing key or the write token.
JOBS_NOT_IN_A_DRY_RUN = ("sign", "publish")
# The job before the build: the second run of a day looks at whether there is anything left to do.
AGAIN = "again"
ONLY_IN_LISTS = {"needs": ["    needs: again"], "if": ["    if: needs.again.outputs.whole != 'true'"]}
# Settings of lists.yml's build job not compared: `outputs` only feeds the sign and publish jobs; `steps` is compared
# step by step. Every other setting (runs-on, permissions, env, if, timeout-minutes, defaults, container, services,
# strategy, ...) must be the same block in both build jobs, or absent from both.
JOB_SETTINGS_NOT_COMPARED = {"outputs": "read only by the sign and publish jobs", "steps": "compared step by step"}
# `${{ }}` expressions allowed in lists-dry-run.yml (review M2). Inside a `run:` script only values no pusher
# controls; anything else goes through env (or is not used at all).
EXPRESSIONS_IN_RUN = {"${{ github.repository }}", "${{ github.sha }}", "${{ job.status }}"}
EXPRESSIONS_ELSEWHERE = {"${{ github.token }}", "${{ github.workspace }}", "${{ github.repository }}",
                         "${{ github.event_name }}", "${{ github.ref }}"}
# Steps of today's dry run named when the dry run was written: present in lists.yml, so copied.
REQUIRED_DRY_STEPS = ("check data files (approved sources only)", "build korin", "plan", "previous manifest",
                      "fetch sources", "build lists", "Echap source", "NOTICE covers the built lists",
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


def keyed_blocks(block, indent):
    """{key: lines} of the keys at `indent` spaces in `block` (comment and blank lines dropped). A key's lines are
    its own line and every deeper line after it."""
    out, cur = {}, None
    pat = re.compile(r"^%s([A-Za-z0-9_-]+):" % (" " * indent))
    for l in block:
        if not l.strip() or l.strip().startswith("#"):
            continue
        m = pat.match(l)
        if m:
            cur = m.group(1)
            if cur in out:
                raise AssertionError("key %r twice" % cur)
            out[cur] = [l]
        elif cur is not None and l.startswith(" " * (indent + 1)):
            out[cur].append(l)
        elif cur is not None:
            raise AssertionError("unexpected line at indent < %d: %r" % (indent + 1, l))
    return out


def top_level(workflow):
    return keyed_blocks(lines(workflow), 0)


def job_settings(workflow, job="build"):
    """{key: lines} of a job's own settings (runs-on, permissions, env, if, timeout-minutes, defaults, ...)."""
    return keyed_blocks(job_block(workflow, job)[1:], 4)


# A YAML block scalar header after `run:` (review R3): literal or folded, with an optional chomping indicator and
# indentation digit in either order, and an optional comment. Its content is every following line indented deeper
# than the `run:` key (or blank).
BLOCK_SCALAR = re.compile(r"^[|>]([1-9][-+]?|[-+][1-9]?)?\s*(#.*)?$")
RUN_KEY = re.compile(r"^        run:(?:\s+(.*))?$")
RUN_CONTENT = "         "  # deeper than the 8-space `run:` key


def run_commands(workflow, job="build"):
    """[(step name, command)] for every command of every `run:` of a job: a `run: x` line, or each line of a
    block scalar (`|`, `|-`, `>`, `>+2`, ...), with shell continuations (trailing backslash) joined. Comment lines
    are kept out."""
    out = []
    for name, ls in steps(workflow, job):
        block = []
        for i, l in enumerate(ls):
            m = RUN_KEY.match(l)
            if m and (m.group(1) is None or BLOCK_SCALAR.match(m.group(1))):
                for x in ls[i + 1:]:
                    if not x.startswith(RUN_CONTENT):
                        break
                    block.append(x.strip())
            elif m:
                block.append(m.group(1))
        cur = ""
        for c in block:
            if c.startswith("#") and not cur:
                continue
            cur = (cur + " " + c) if cur else c
            if cur.endswith("\\"):
                cur = cur[:-1].rstrip()
                continue
            out.append((name, cur))
            cur = ""
        if cur:
            out.append((name, cur))
    return out


def expressions(workflow):
    """([(line, expr)] inside `run:` scripts, [(line, expr)] anywhere else). Comment lines are included: GitHub
    expands `${{ }}` in a `run:` script before the shell sees it, so a `#` comment there is no protection (review R1)."""
    in_run, other, run_block = [], [], False
    for l in lines(workflow):
        if run_block and (l.startswith(RUN_CONTENT) or not l.strip()):
            target = in_run
        else:
            run_block = False
            target = other
            m = RUN_KEY.match(l)
            if m:
                run_block = m.group(1) is None or bool(BLOCK_SCALAR.match(m.group(1)))
                target = in_run
        found = re.findall(r"\$\{\{.*?\}\}", l)
        if l.count("${{") != len(found):
            raise AssertionError("a `${{` not closed on its line: %r" % l)
        target.extend((l, e) for e in found)
    return in_run, other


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
            # `publish_lists.py sources` (Plan 5c Task 13) writes the source assets into out/ and makes no request:
            # it has no API client and its step no token. Every other publish_lists.py command is a dry run.
            if "publish_lists.py sources " in c:
                self.assertNotIn("--dry-run", c)
            elif "publish_lists.py" in c:
                self.assertIn("--dry-run", c, c)
            if re.search(r"\bgh api\b", c):
                self.assertIsNone(re.search(r"(^|\s)(-X|--method|-f|-F|--field|--raw-field|--input)(\s|=)", c), c)
        self.assertNotIn("GITHUB_TOKEN", "\n".join(dict(steps(DRY))["source assets of copyleft lists"]))
        # Whatever started it, plan_publish is asked about a push: never SIGN or PUBLISH.
        plan = dict(steps(DRY))["plan"]
        self.assertIn("          EVENT: push", plan)
        self.assertIn("          ON_MAIN: 'false'", plan)

    def test_dry_run_workflow_uploads_no_artifact(self):
        # 0e runs before the source clean-up, on out-of-V1 sources without the false-positive
        # control, so nothing built here may leave the run: no artifact, cache, page or release upload, and no
        # action at all (the build job of lists.yml uses actions only to upload).
        t = text(DRY)
        for word in ("upload-artifact", "upload-pages-artifact", "upload-release-asset", "action-gh-release",
                     "actions/cache", "gh release upload", "gh release create", "uploads.github.com",
                     "--upload-file", "curl -T", "curl --upload"):
            self.assertAbsent(word, t)
        self.assertEqual([l for l in lines(DRY) if re.match(r"^\s*(- )?uses:", l)], [])

    def test_dry_run_workflow_uploads_and_prints_nothing_named(self):
        # No fp-report or entry dump is uploaded or printed. An allowlist (review M3): every command that
        # reads or prints a file (a shell reader, a pipe filter, python3, or a Python open/read) must be one of
        # FILE_READERS, each reviewed: today's dry run prints the plan, per-source counts, `ls -l` of out/ and the
        # publish dry-run log. Two steps read more and print counts only: the Echap step (scripts/check_echap.py since
        # FP-R) reads sources.json, the manifest, build.out, the source's download and its list; `publish_lists.py
        # sources` reads the downloads of the copyleft lists and prints only each source asset's name and its numbers
        # of entries and files. A new reading command, in this file and lists.yml alike, goes red here until it is reviewed and added.
        t = text(DRY)
        for word in ("fp-report", "fp-local", "entries-"):
            self.assertAbsent(word, t)
        found = [(n, c) for n, c in run_commands(DRY) if FILE_READER.search(c)]
        unknown = [x for x in found if x not in FILE_READERS]
        self.assertEqual(unknown, [], "unreviewed commands that read or print files")
        self.assertEqual(sorted(found), sorted(FILE_READERS))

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
        dry_only = [(n, ls) for n, ls in dry_steps if n in DRY_ONLY_STEPS]
        self.assertEqual(dry_only, list(DRY_ONLY_STEPS.items()))
        self.assertEqual(dry_steps[-len(dry_only):], dry_only)  # last, after the copied steps
        dry_steps = [x for x in dry_steps if x[0] not in DRY_ONLY_STEPS]
        self.assertEqual([n for n, _ in dry_steps], [n for n, _ in expected])
        for (n, want), (_, got) in zip(expected, dry_steps):
            self.assertEqual(got, want, "step %r of lists-dry-run.yml differs from lists.yml" % n)
        for n in REQUIRED_DRY_STEPS:
            self.assertIn(n, [x for x, _ in dry_steps])

    def test_dry_run_workflow_settings_match_lists_yml(self):
        # Review I1: what is around the steps (workflow env and defaults, the build job's runs-on, permissions,
        # env, if, timeout, defaults, ...) is the same in both, apart from the parts listed as not compared.
        lists_top, dry_top = top_level(LISTS), top_level(DRY)
        compared = lambda d, skip: {k: v for k, v in d.items() if k not in skip}
        self.assertEqual(compared(dry_top, TOP_LEVEL_NOT_COMPARED), compared(lists_top, TOP_LEVEL_NOT_COMPARED))
        for k in TOP_LEVEL_NOT_COMPARED:
            self.assertIn(k, lists_top)
            self.assertIn(k, dry_top)
        self.assertEqual(lists_top["concurrency"], LISTS_CONCURRENCY)
        self.assertEqual(dry_top["concurrency"], DRY_CONCURRENCY)
        self.assertEqual(top_jobs(LISTS), [AGAIN, "build"] + list(JOBS_NOT_IN_A_DRY_RUN))
        self.assertEqual(top_jobs(DRY), ["build"])
        lists_job, dry_job = job_settings(LISTS), job_settings(DRY)
        self.assertEqual({k: lists_job.pop(k, None) for k in ONLY_IN_LISTS}, ONLY_IN_LISTS)
        self.assertEqual(compared(dry_job, JOB_SETTINGS_NOT_COMPARED), compared(lists_job, JOB_SETTINGS_NOT_COMPARED))
        self.assertIn("outputs", lists_job)
        self.assertNotIn("outputs", dry_job)
        self.assertIn("      KORIN: ${{ github.workspace }}/core/target/release/korin", dry_job["env"])

    def test_the_second_run_of_a_day_builds_only_if_something_is_missing(self):
        on = "\n".join(top_level(LISTS)["on"])
        self.assertEqual(re.findall(r"cron: '([^']+)'", on), ["41 4 * * *", "41 16 * * *"])
        settings = job_settings(LISTS, AGAIN)
        self.assertEqual(settings["permissions"], ["    permissions:", "      contents: read"])
        # The job always runs, or the build would be skipped with it; only its steps are of the second run.
        self.assertFalse({"if", "needs", "environment", "env"} & set(settings))
        for name, ls in steps(LISTS, AGAIN):
            self.assertEqual(step_if(ls), "if: github.event.schedule == '41 16 * * *'", name)
        look = "\n".join(dict(steps(LISTS, AGAIN))["look at the lists of today"])
        self.assertIn("whole=whole=false", look)
        self.assertLess(look.index("manifest verify --public data/keys/lists.pub"), look.index("carry_lists.py whole"))
        # Every file of it is looked at, and its notes.
        self.assertIn('gh release download lists-current --repo "$REPO" --dir "$d" &&', look)
        self.assertIn('gh api "repos/$REPO/releases/tags/lists-current" > "$RUNNER_TEMP/release.json"', look)
        self.assertIn('carry_lists.py whole --before "$d" --release "$RUNNER_TEMP/release.json" --repo "$REPO")', look)
        for job in (AGAIN,):
            self.assertNotIn("secrets.", "\n".join(job_block(LISTS, job)))

    def test_without_the_signing_key_this_repository_fails_and_a_copy_says_so(self):
        # The step itself, with the key missing or blank: a day without publishing must not look like a good one.
        script = [l.strip() for l in dict(steps(LISTS, "sign"))["sign"]]
        script = "\n".join(script[script.index("run: |") + 1:])
        for repository, code, kind in (("Egt17baa/EgtKorin", 1, "error"), ("otra/EgtKorin", 0, "warning")):
            for key in ("", " \n\t"):
                with tempfile.TemporaryDirectory() as d:
                    out = Path(d) / "output"
                    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={
                        "PATH": os.environ["PATH"], "GITHUB_REPOSITORY": repository, "LISTS_SIGNING_KEY": key,
                        "GITHUB_OUTPUT": str(out), "RUNNER_TEMP": d, "KORIN": "false"})
                    self.assertEqual(done.returncode, code, done.stderr)
                    self.assertIn("::%s::LISTS_SIGNING_KEY is missing" % kind, done.stdout)
                    self.assertEqual(out.read_text(encoding="utf-8"), "signed=false\n")
                    self.assertFalse((Path(d) / "lists.key").exists())

    def test_only_the_head_of_main_signs_and_publishes(self):
        # An old run started again has old data and today's date: what has left the lists since would be back in them.
        for job, last in (("sign", "sign"), ("publish", "publish")):
            found = steps(LISTS, job)
            names = [n for n, _ in found]
            at = names.index("the commit is still the head of main")
            self.assertEqual(names[at + 1], last, "nothing between the two")
            step = "\n".join(found[at][1])
            for line in ("GH_TOKEN: ${{ github.token }}", "REPO: ${{ github.repository }}", "SHA: ${{ github.sha }}",
                         "run: scripts/still_main.sh"):
                self.assertIn(line, step)
            self.assertNotIn("continue-on-error", step)
            self.assertIsNone(re.search(r"^        if:", step, re.M))
        self.assertNotIn("still_main", "\n".join(job_block(LISTS, "build")) + (WORKFLOWS / DRY).read_text(encoding="utf-8"))

    def test_still_main(self):
        sha, other = "a" * 64, "b" * 64
        for answer, given, code, said in (("echo %s" % sha, sha, 0, "ok"), ("echo %s" % other, sha, 1, "start a new run"),
                                          ("exit 1", sha, 1, "cannot be read"), ("true", sha, 1, "cannot be read"),
                                          ("echo null", sha, 1, "cannot be read"), ("echo %s; exit 1" % sha, sha, 1, "cannot be read"),
                                          ("true", "", 1, "cannot be read")):
            with self.subTest(answer=answer, given=given), tempfile.TemporaryDirectory() as d:
                gh = Path(d) / "gh"
                gh.write_text('#!/bin/sh\n[ "$*" = "api repos/o/r/git/ref/heads/main --jq .object.sha" ] || exit 9\n%s\n' % answer)
                gh.chmod(0o755)
                done = subprocess.run([str(WORKFLOWS.parent.parent / "scripts/still_main.sh")], capture_output=True, text=True,
                                      env={"PATH": d + ":" + os.environ["PATH"], "REPO": "o/r", "SHA": given})
                self.assertEqual(done.returncode, code, done.stdout + done.stderr)
                self.assertIn(said, done.stdout)

    def test_what_is_kept_goes_before_every_check(self):
        build = "\n".join(dict(steps(LISTS))["build lists"])
        order = ['"$KORIN" lists build', "carry_lists.py apply", 'cat "$RUNNER_TEMP/build.out"', "plan_publish.py stamp"]
        self.assertEqual(sorted(order, key=build.index), order)
        self.assertIn('if [ "$rc" -eq 0 ]; then\n            before=()', build)

    def test_the_build_takes_out_the_hashes_of_good_files(self):
        # The list of data/hashes-allow.txt (what it does is tested with korin: core/crates/korin-cli/tests/cli.rs). Without
        # the option the build would be as green, and a good file would be called malware.
        for workflow in (LISTS, DRY):
            korin = [c for n, c in run_commands(workflow) if n == "build lists" and c.startswith('"$KORIN" lists build ')]
            self.assertEqual(len(korin), 1, workflow)
            args = korin[0].split()
            self.assertEqual(args.count("--hashes-allow"), 1, workflow)
            file = args[args.index("--hashes-allow") + 1]
            self.assertEqual(file, "data/hashes-allow.txt")
            self.assertTrue((WORKFLOWS.parent.parent / file).is_file())
            # Nothing else gives it, or takes its place.
            self.assertEqual(sum("hashes-allow" in c for _, c in run_commands(workflow)), 1, workflow)

    def test_dry_run_workflow_expressions_are_allowlisted(self):
        # Review M2: no pusher-controlled value (branch name, commit message, github.event.*) in a script.
        in_run, other = expressions(DRY)
        self.assertEqual([x for x in in_run if x[1] not in EXPRESSIONS_IN_RUN], [])
        self.assertEqual([x for x in other if x[1] not in EXPRESSIONS_ELSEWHERE], [])
        self.assertEqual([l for l, e in other if e == "${{ github.ref }}"], ["  group: lists-dry-run-${{ github.ref }}"])
        self.assertEqual([l for l, e in other if e == "${{ github.event_name }}"],
                         ["          EVENT: ${{ github.event_name }}", "          TRIGGER: ${{ github.event_name }}"])

    def test_dry_run_workflow_triggers_are_exactly_push_and_dispatch(self):
        # Review M1: exactly a push on lists.yml's paths plus this file, and a workflow_dispatch without inputs.
        # Any other trigger (pull_request, pull_request_target, workflow_run, schedule, ...) goes red.
        on = top_level(DRY)["on"]
        self.assertEqual(on[0], "on:")
        triggers = keyed_blocks(on[1:], 2)
        self.assertEqual(list(triggers), ["push", "workflow_dispatch"])
        paths = push_paths(LISTS) + [".github/workflows/lists-dry-run.yml"]
        self.assertEqual(triggers["push"], ["  push:", "    paths:"] + ["      - '%s'" % p for p in paths])
        self.assertEqual(triggers["workflow_dispatch"], ["  workflow_dispatch:"])


if __name__ == "__main__":
    unittest.main()


class PublishJobNames(unittest.TestCase):
    """Review of Task 18, m-3: the names the publish job accepts are exactly the build's plus manifest.sig (the one
    file the sign job adds). Before this test, upstream.json was missing from the publish job since FP-2."""

    @staticmethod
    def name_re(job, step):
        found = [l.strip() for _, ls in steps(LISTS, job) if _ == step for l in ls if l.strip().startswith("re='")]
        if len(found) != 1:
            raise AssertionError("one re= in %s / %s: %r" % (job, step, found))
        return found[0][len("re='"):-1]

    @staticmethod
    def alternatives(regex):
        """The top-level alternatives of ^(...)$."""
        assert regex.startswith("^(") and regex.endswith(")$"), regex
        body, out, depth, cur = regex[2:-2], [], 0, ""
        for ch in body:
            if ch == "|" and depth == 0:
                out.append(cur)
                cur = ""
                continue
            depth += ch == "("
            depth -= ch == ")"
            cur += ch
        return out + [cur]

    def test_publish_job_names_are_the_builds_plus_the_signature(self):
        build = self.alternatives(self.name_re("build", "check unsigned out dir"))
        publish = self.alternatives(self.name_re("publish", "join and check contents"))
        self.assertEqual(sorted(publish), sorted(build + [r"manifest\.sig"]))
        self.assertIn(r"upstream\.json", publish)
        self.assertNotIn(r"licence-check\.json", publish)  # never a release file
        self.assertEqual(self.alternatives("^(a|(b|c)d|e)$"), ["a", "(b|c)d", "e"])

    def test_the_names_admit_every_published_kind_and_no_other(self):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import publish_lists
        for job, step in (("build", "check unsigned out dir"), ("publish", "join and check contents")):
            regex = self.name_re(job, step)
            kinds = self.alternatives(regex)[0].split(")", 1)[0].lstrip("(").split("|")
            self.assertEqual(sorted(kinds), sorted(publish_lists.LIST_KINDS), job)
            self.assertTrue(re.match(regex, "stalkerware-0123456789abcdef.khs"), job)
            self.assertIsNone(re.match(regex, "exclude-0123456789abcdef.kfl"), job)
        self.assertEqual(len(publish_lists.LIST_KINDS), 9)
        self.assertIn("only the nine published kinds", text(LISTS))

    def test_the_builder_gets_the_public_test_certificates(self):
        for wf in (LISTS, DRY):
            build = "\n".join(dict(steps(wf))["build lists"])
            self.assertIn("--public-test-certificates data/certificados-publicos-de-prueba.txt \\\n", build, wf)
            # Every other data file of the build is given the same way, and this one exists.
            self.assertTrue((WORKFLOWS.parent.parent / "data" / "certificados-publicos-de-prueba.txt").is_file())


class FpReportNeverUploaded(unittest.TestCase):
    """Plan 5c Task FP-3, amendment 70: what the CI uploads is published."""

    # A path an upload may never hold: the removed-entry report, its folder, or a dump of entries (FP-4).
    FORBIDDEN = ("fp-report", "fp-local", "dump")

    @staticmethod
    def upload_paths(text):
        """The `path` values of every actions/upload-artifact step of a workflow (one per line of a block)."""
        out, ls = [], text.splitlines()
        for i, line in enumerate(ls):
            if not re.match(r"^\s*(- )?uses: actions/upload-artifact@", line):
                continue
            indent = len(line) - len(line.lstrip(" -"))
            for j in range(i + 1, len(ls)):
                cur = ls[j]
                if cur.strip() and len(cur) - len(cur.lstrip(" ")) < indent or cur.lstrip().startswith("- "):
                    break
                m = re.match(r"^(\s*)path:\s*(.*)$", cur)
                if not m:
                    continue
                if m.group(2) in ("|", ">"):
                    deeper = len(m.group(1))
                    for k in range(j + 1, len(ls)):
                        if ls[k].strip() and len(ls[k]) - len(ls[k].lstrip(" ")) <= deeper:
                            break
                        if ls[k].strip():
                            out.append(ls[k].strip())
                else:
                    out.append(m.group(2).strip())
        return out

    def test_summary_names_held_sources_with_counsels_line(self):
        # Counsel's texts for FP-3 (T-HOLD-LOG, condition (a)): the run summary of both workflows turns each
        # `held <id>` into the one public line, publish_lists.HOLD_LOG_LINE; no `held` line goes there raw.
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import publish_lists
        self.assertEqual(SUMMARY_HELD, "sed -nE 's/^held ([a-z0-9-]{1,32})$/%s/p' \"$RUNNER_TEMP/build.out\" >> "
                         "\"$GITHUB_STEP_SUMMARY\"" % (publish_lists.HOLD_LOG_LINE % "\\1"))
        for wf in (LISTS, DRY):
            text = (WORKFLOWS / wf).read_text(encoding="utf-8")
            self.assertEqual(text.count(SUMMARY_HELD), 1, wf)
            for line in text.splitlines():
                if "GITHUB_STEP_SUMMARY" in line and "grep" in line:
                    self.assertIsNone(re.search(r"[(|]held[|)]", line), (wf, line))

    def test_popularity_file_is_never_an_artifact_or_asset(self):
        # Plan 5c Task FP-2 Step 6 (fuentes-de-datos.md §10.2, condition 2): the CrUX file is written by the fetch into
        # $RUNNER_TEMP/downloads and read there by the build, the exit gate and the live check; no upload, cache or
        # release step of any workflow holds that folder or a popularity file, and the publish job accepts no such name.
        words = ("downloads", "popularity", "crux", ".csv")
        for wf in sorted(WORKFLOWS.glob("*.yml")):
            text = wf.read_text(encoding="utf-8")
            for path in self.upload_paths(text) + self.cache_paths(text):
                for word in words:
                    self.assertNotIn(word, path.lower(), (wf.name, path))
            self.assertNotIn("POPULARITY", "\n".join(l for l in text.splitlines() if "release upload" in l), wf.name)
        lists_cache = self.cache_paths((WORKFLOWS / LISTS).read_text(encoding="utf-8"))
        self.assertEqual(lists_cache, ["~/licence-state", "~/licence-state"])  # restore and save, nothing else
        self.assertIn("|", "\n".join(self.cache_paths("- uses: actions/cache@x\n  with:\n    path: |\n      a|b\n")))
        for wf in (LISTS, DRY):
            fetch = "\n".join(dict(steps(wf))["fetch sources"])
            self.assertIn('--out "$RUNNER_TEMP/downloads"', fetch, wf)
            self.assertIn('--popularity-env "$GITHUB_ENV"', fetch, wf)
            build = "\n".join(dict(steps(wf))["build lists"])
            self.assertIn('out="$RUNNER_TEMP/out"', build, wf)
        names = PublishJobNames.alternatives(PublishJobNames.name_re("publish", "join and check contents"))
        for name in names:
            for word in ("crux", "popularity", "csv"):
                self.assertNotIn(word, name)
        # The source assets of the copyleft lists pack only copyleft downloads of a published kind: CrUX is neither.
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import publish_lists
        self.assertNotIn("CC-BY-4.0", publish_lists.COPYLEFT_SOURCES)
        self.assertNotIn("popularity", publish_lists.LIST_KINDS)

    @staticmethod
    def cache_paths(text):
        """The `path` values of every actions/cache step (restore and save) of a workflow."""
        out, ls = [], text.splitlines()
        for i, line in enumerate(ls):
            if not re.match(r"^\s*(- )?uses: actions/cache", line):
                continue
            for j in range(i + 1, min(i + 6, len(ls))):
                m = re.match(r"^(\s*)path:\s*(.*)$", ls[j])
                if not m:
                    continue
                if m.group(2) in ("|", ">"):
                    for cur in ls[j + 1:]:
                        if cur.strip() and len(cur) - len(cur.lstrip(" ")) <= len(m.group(1)):
                            break
                        if cur.strip():
                            out.append(cur.strip())
                else:
                    out.append(m.group(2).strip())
                break
        return out

    def test_no_upload_artifact_path_holds_fp_report_or_dumps(self):
        found = {}
        for wf in sorted(WORKFLOWS.glob("*.yml")):
            for path in self.upload_paths(wf.read_text(encoding="utf-8")):
                found.setdefault(wf.name, []).append(path)
                for word in self.FORBIDDEN:
                    self.assertNotIn(word, path, (wf.name, path))
                # Never a folder that could hold them: the runner's temp or work root, or the checkout.
                bare = path.rstrip("/")
                self.assertNotIn(bare, ("${{ runner.temp }}", "${{ github.workspace }}", ".", ""), (wf.name, path))
        # The parser sees the uploads of lists.yml (out/ among them).
        self.assertIn("${{ runner.temp }}/out/", found.get(LISTS, []))
        # Fabricated: a path holding the report, or its folder, is caught.
        bad = "      - uses: actions/upload-artifact@x\n        with:\n          path: |\n            a\n" \
              "            ${{ runner.temp }}/fp-local/\n"
        self.assertEqual(self.upload_paths(bad), ["a", "${{ runner.temp }}/fp-local/"])
