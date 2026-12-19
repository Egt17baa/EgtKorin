# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §44 (full run 093ad8b), the harness round: what the judges (look_rows.py, look_oracle.py)
make of the new lines, and where each fix lives in the instrumented tests and the other app (they run on a device
only). realtime_matrix.sh itself is run whole in test_realtime_matrix_hz.py.

- arrivals: `unknown` reads «not judged», never «unexplained» (§44.5);
- frozen prefix: a handshake between the two writes; fewer than 400 of 500 stats between them is «not established»,
  which §45.5 makes «not judged», not red; a frozen prefix found stays red (H-C);
- §45.5: the row kept on every version, 0 COMPLETE rows with size 0 in every dump (`complete-empty`);
- media-reads: a read that failed after the row was found is a fact only with a passing control (n-4, §44.5);
- H-A: a trace that lost its head leaves only its trace-based parts «not judged»;
- H-D: the twin-first phase in a folder of its own, its cleanup checked;
- §44.2: the racy retry of `analyzer_died` declared (at most two deaths for a fresh file), and its note."""
import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_faults as ef  # noqa: E402
import look_oracle as lo  # noqa: E402
import look_rows as lr  # noqa: E402
from test_h42_harness import E2E, LOOK, WRITER, fun  # noqa: E402
from test_look_rows import all_green, verdicts  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
QUEUE = (ROOT / "android/app/src/main/kotlin/io/github/egt17baa/egtkorin/files/FileScanQueue.kt").read_text(
    encoding="utf-8")
E2E_KT = (ROOT / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/filter/E2e.kt").read_text(
    encoding="utf-8")
A = "a" * 64
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
TRY = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look pc app_running="))
MEDIA = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look stuck_watched media_reads="))
CONTROL = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look stuck_watched media_control "))


class ArrivalsWordingTest(unittest.TestCase):
    """§44.5: a case whose trace was not whole has no count: «not judged», not «unexplained arrivals»."""

    def test_unknown_reads_not_judged(self):
        text = all_green().replace("rt8 look arrivals case=writers config=both unexplained_events=0 stored_file=0",
                                   "rt8 look arrivals case=writers config=both unexplained_events=unknown "
                                   "stored_file=unknown")
        lost = text + "rt8 look trace_parts case=writers config=both judged=no reason=log_lost\n"
        self.assertEqual("fail", verdicts(text)["arrivals"].result)  # §41 m-B: no whole trace, no evidence of 0
        r = verdicts(lost)["arrivals"]
        # Fix round 1 (review M-2): a count lost with the trace's head (H-A) is «not judged» as a result, not a red.
        self.assertEqual(("not_judged", "not_judged"), (r.result, r.red))
        self.assertIn("writers/both", r.reason)
        self.assertNotIn("unexplained arrivals", r.reason)

    def test_a_case_with_no_line_is_still_red(self):
        text = all_green().replace("rt8 look arrivals case=writers config=both unexplained_events=0 stored_file=0\n",
                                   "")
        r = verdicts(text)["arrivals"]
        self.assertEqual("fail", r.result)
        self.assertIn("writers/both no line", r.reason)

    def test_a_count_is_still_an_unexplained_arrival(self):
        text = all_green().replace("rt8 look arrivals case=writers config=both unexplained_events=0 stored_file=0",
                                   "rt8 look arrivals case=writers config=both unexplained_events=2 stored_file=0")
        r = verdicts(text)["arrivals"]
        self.assertEqual("fail", r.result)
        self.assertIn("unexplained arrivals", r.reason)

    def test_a_count_and_an_unknown_say_both(self):
        text = all_green().replace("rt8 look arrivals case=writers config=both unexplained_events=0 stored_file=0",
                                   "rt8 look arrivals case=writers config=both unexplained_events=2 stored_file=0")
        text = text.replace("rt8 look arrivals case=modify config=both unexplained_events=0 stored_file=0",
                            "rt8 look arrivals case=modify config=both unexplained_events=unknown stored_file=unknown")
        text += "rt8 look trace_parts case=modify config=both judged=no reason=log_lost\n"
        r = verdicts(text)["arrivals"]
        self.assertEqual("fail", r.result)
        self.assertIn("unexplained arrivals", r.reason)
        self.assertIn("writers/both", r.reason)
        self.assertIn("not judged", r.reason)
        self.assertIn("modify/both", r.reason)


class FrozenHandshakeTest(unittest.TestCase):
    """H-C: the 200 ms wait becomes a handshake (first write, the looker's stat, its answer, second write); a try
    with fewer than 400 of 500 stats between the writes is «not established». §45.5: that is «not judged»
    (`result=not_judged`), never red and never green; a frozen prefix found stays red."""

    @staticmethod
    def with_between(between, files=500):
        return TRY.replace("prefix=files=500,", f"prefix=files={files},").replace(
            ",between=498,", f",between={between},")

    def test_399_of_500_is_not_established_and_not_judged(self):
        r = verdicts(all_green().replace(TRY, self.with_between(399)))["frozen-prefix"]
        self.assertEqual("not_judged", r.result)
        self.assertEqual("not_judged", r.red)
        self.assertTrue(r.reason.startswith("not judged"), r.reason)
        self.assertIn("not established", r.reason)
        self.assertIn("399 of 500", r.reason)
        self.assertRegex(r.line(), r"row=frozen-prefix result=not_judged .* red=not_judged reason=not judged")

    def test_two_files_not_all_compared_is_not_judged(self):
        r = verdicts(all_green().replace("two_compared=500", "two_compared=40"))["frozen-prefix"]
        self.assertEqual("not_judged", r.result)

    def test_a_frozen_prefix_found_with_too_few_stats_is_still_red(self):
        pc = next(ln for ln in all_green().splitlines() if ln.startswith("look case=pc config=control "))
        text = all_green().replace(TRY, self.with_between(45)).replace(
            pc, pc.replace(" frozen=0", " frozen=1") + " frozen_all=d/two/p-7.txt:20/40")
        self.assertEqual("fail", verdicts(text)["frozen-prefix"].result)

    def test_no_line_is_still_not_run_and_red(self):
        pc = next(ln for ln in all_green().splitlines() if ln.startswith("look case=pc config=control "))
        r = verdicts(all_green().replace(pc, pc.replace(" frozen=0", "")))["frozen-prefix"]
        self.assertEqual("fail", r.result)

    def test_no_prefix_line_at_all_is_not_run_and_red(self):
        """Fix round 1 (review M-3): no try said its two-write files, so the handshake never ran (§45.2)."""
        text = all_green().replace(TRY, TRY.split(" prefix=")[0].replace("rt8 look pc app_running=no",
                                                                          "rt8 look pc app_running=no"))
        text = "\n".join(ln for ln in text.splitlines() if not ln.startswith("rt8 look pc app_running=")) + "\n"
        r = verdicts(text)["frozen-prefix"]
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("not run", r.reason)

    def test_a_failed_stat_is_not_between(self):
        """Fix round 1 (review M-4): an answer with no size (the stat failed, -1) is no stat between the writes."""
        body = fun(WRITER, "    private static String twoWrites(")
        self.assertIn("boolean early = asked && size != null && size >= 0L;", body)
        self.assertLess(body.index("boolean early = asked"), body.index("if (early) between++;"))

    def test_400_of_500_is_established(self):
        r = verdicts(all_green().replace(TRY, self.with_between(400)))["frozen-prefix"]
        self.assertEqual("pass", r.result, r.reason)

    def test_the_share_holds_for_another_count_of_files(self):
        ten = all_green().replace("two_compared=500", "two_compared=10")
        self.assertEqual("not_judged", verdicts(ten.replace(TRY, self.with_between(7, 10)))["frozen-prefix"].result)
        r = verdicts(ten.replace(TRY, self.with_between(8, 10)))["frozen-prefix"]
        self.assertEqual("pass", r.result, r.reason)

    def test_every_try_must_establish_it(self):
        pc = next(ln for ln in all_green().splitlines() if ln.startswith("look case=pc config=control "))
        text = all_green().replace(f"{TRY}\n{pc}", f"{self.with_between(45)}\n{pc}\n{TRY}\n{pc}")
        r = verdicts(text)["frozen-prefix"]
        self.assertEqual("not_judged", r.result)
        self.assertIn("45 of 500", r.reason)

    def test_the_writer_hands_the_stat_over_between_the_writes(self):
        self.assertNotIn("PREFIX_STAT_WAIT_MS", WRITER)
        body = fun(WRITER, "    private static String twoWrites(")
        order = [body.index(s) for s in ("stream.write(bytes, 0, half)", "looker.ask(name", "stream.write(bytes, half,")]
        self.assertEqual(sorted(order), order)
        looker = fun(WRITER, "    private static final class PrefixLooker")
        self.assertIn("Os.stat(", looker)
        # The answer is awaited, bounded, and a late one does not count as between.
        self.assertRegex(WRITER, r"PREFIX_ANSWER_MS = \d[\d_]*L;")
        self.assertIn("PREFIX_ANSWER_MS", body)


class NotJudgedTableTest(unittest.TestCase):
    """§45.3, §45.5: a row «not judged» is marked as such in the table and named for the director; it does not turn
    the column red, and it is not a pass."""

    def test_the_table_marks_it_and_names_it(self):
        import subprocess
        script = (ROOT / "scripts/realtime_matrix.sh").read_text(encoding="utf-8")
        table_part = script[script.index("\nrows=(1 2 3") + 1:]
        listed = re.search(r"^rows=\(([^)]*)\)", script, re.M).group(1).split()
        text = all_green().replace(TRY, FrozenHandshakeTest.with_between(45))
        lines = [r.line() for r in lr.judge(text)]
        lines += [f"RealtimeMatrixTest row={n} result=pass ms=1 bound=2 triggers=both" for n in listed
                  if n not in lr.ROW_IDS]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; rows_file='{d}/rows.txt'; junit_file='{d}/j.txt'; sdk=99; release=x\n"
            (Path(d) / "j.txt").write_text("", encoding="utf-8")
            done = subprocess.run(["bash", "-c", head + table_part], capture_output=True, text=True, check=False)
        rows = {ln.split("|")[1].strip(): ln for ln in done.stdout.splitlines() if ln.startswith("| ")}
        self.assertIn("| not judged (decisions-7 §45.3) |", rows["frozen-prefix"])
        self.assertIn("Not judged, for the director to rule (decisions-7 §45.3): frozen-prefix", done.stdout)
        self.assertNotIn("Reds not predicted", done.stdout)
        self.assertNotIn("Column green:", done.stdout)
        self.assertIn("Column green but for the rows not judged (frozen-prefix)", done.stdout)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)


class CompleteEmptyTest(unittest.TestCase):
    """§45.5: the row kept on every version is the count the director ran on 093ad8b: 0 COMPLETE rows with size 0 in
    every rows dump of the run (`complete-empty`)."""

    LINE = "rt8 look complete_empty dumps=19 rows=171290 complete_empty=0 empty_dumps=0"

    def row(self, text):
        return verdicts(text)["complete-empty"]

    def test_none_passes(self):
        self.assertIn("complete-empty", lr.ROW_IDS)
        r = self.row(all_green())
        self.assertEqual("pass", r.result, r.reason)

    def test_one_is_red(self):
        bad = self.LINE.replace("complete_empty=0", "complete_empty=1") + " complete_empty_all=look-x.rows:d/f.txt"
        r = self.row(all_green().replace(self.LINE, bad))
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("d/f.txt", r.reason)

    def test_no_rows_or_an_unproven_dump_is_not_run(self):
        """Fix round 1 (review I-3): a failed run-as pull is no evidence of 0. Director decisions-7 §57.3 H1: the proof
        is the count the case logged; an empty dump whose case logged more rows, or none, is not run (an empty dump
        whose case logged 0 is run: test_hfix.H1DumpCountTest)."""
        unproven = "unproven_dumps=1 unproven_dumps_all=look-writers-both.rows:logged=none/pulled=0"
        for bad in (self.LINE.replace("rows=171290", "rows=0"),
                    self.LINE.replace("empty_dumps=0", "empty_dumps=1 empty_dumps_all=look-writers-both.rows") + " "
                    + unproven,
                    self.LINE):
            r = self.row(all_green().replace(self.LINE + " unproven_dumps=0", bad))
            self.assertEqual(("fail", "not_predicted"), (r.result, r.red), bad)
            self.assertIn("not run", r.reason)
        r = self.row(all_green().replace(self.LINE + " unproven_dumps=0", self.LINE + " " + unproven))
        self.assertIn("look-writers-both.rows:logged=none/pulled=0", r.reason)

    def test_the_script_names_the_empty_dumps(self):
        import subprocess
        script = (ROOT / "scripts/realtime_matrix.sh").read_text(encoding="utf-8")
        body = script[script.index("complete_empty() {"):script.index("\n}\n", script.index("complete_empty() {")) + 3]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "look-a-both.rows").write_text("row COMPLETE 3 " + A + " d/a\nrow COMPLETE 0 - d/z\n",
                                                      encoding="utf-8")
            (Path(d) / "look-b-both.rows").write_text("", encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; look_file='{d}/look.txt'\n"
            done = subprocess.run(["bash", "-c", head + body + "complete_empty\n"], capture_output=True, text=True,
                                  check=False)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("dumps=2 rows=2 complete_empty=1", done.stdout)
        self.assertIn("empty_dumps=1 empty_dumps_all=look-b-both.rows", done.stdout)

    def test_no_dump_or_no_line_is_not_run(self):
        r = self.row(all_green().replace(self.LINE, self.LINE.replace("dumps=19", "dumps=0")))
        self.assertEqual("fail", r.result)
        r = self.row(all_green().replace(self.LINE + " unproven_dumps=0\n", ""))
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)


class ControlPathOracleTest(unittest.TestCase):
    """n-4: the oracle names, in stuck_watched's line, a file of the case that is not stuck (both listings have it, the
    same size and hash, not empty): the media reads' control."""

    def test_the_line_names_a_file_that_is_not_stuck(self):
        lower = {"d/a": (32, A), "d/empty": (0, EMPTY), "d/ok": (32, A), "d/renamed/c": (32, A)}
        fuse = {"d/a": (0, EMPTY), "d/empty": (0, EMPTY), "d/ok": (32, A), "d/renamed/c": (32, A)}
        r = lo.compare(lower, fuse, {}, {}, want_rows=True)
        self.assertIn(" control_path=d/ok", lo.stuck_line("x", "both", r, lo.stuck_rows(r, {}, "renamed")))

    def test_none_when_every_file_is_stuck(self):
        lower = {"d/a": (32, A)}
        r = lo.compare(lower, {"d/a": (0, EMPTY)}, {}, {}, want_rows=True)
        self.assertIn(" control_path=none", lo.stuck_line("x", "both", r, lo.stuck_rows(r, {}, "renamed")))


class MediaControlTest(unittest.TestCase):
    """n-4: a control query on a file that is not stuck, same process, same query. With it passing, every outcome for
    a stuck file is a fact, a read that failed after the row was found included; without it, «not established»."""

    READ_FAILED = ("rt8 look stuck_watched media_read path=d/f-1.txt row=FAILED where=judged query_rows=1 id=7 "
                   "media_size=0 bytes=none sha=none error=FileNotFoundException:x sha_match=no answer=read_failed")

    def row(self, text):
        return verdicts(text)["media-reads"]

    @staticmethod
    def one_failed():
        return MEDIA.replace("media_reads=40 ", "media_reads=39 ").replace("read_failed=0", "read_failed=1")

    def test_a_passing_control_makes_a_failed_read_after_the_row_a_fact(self):
        text = all_green().replace(MEDIA, f"{self.READ_FAILED}\n{self.one_failed()}")
        r = self.row(text)
        self.assertEqual("pass", r.result, r.reason)

    def test_without_a_passing_control_it_is_not_judged(self):
        # Director decisions-7 §53.3: never red, never green without the control.
        for control in (CONTROL.replace("control=passed", "control=failed"), ""):
            r = self.row(all_green().replace(CONTROL, control))
            self.assertEqual(("not_judged", "not_judged"), (r.result, r.red), control)
            self.assertIn("not established", r.reason)

    def test_a_failed_read_without_a_control_is_not_judged(self):
        text = all_green().replace(MEDIA, f"{self.READ_FAILED}\n{self.one_failed()}")
        r = self.row(text.replace(CONTROL, CONTROL.replace("control=passed", "control=failed")))
        self.assertEqual("not_judged", r.result)
        self.assertIn("not established", r.reason)

    def test_an_error_before_the_row_was_found_is_still_unknown(self):
        before = self.READ_FAILED.replace("query_rows=1 id=7", "query_rows=-1 id=none").replace(
            "answer=read_failed", "answer=error")
        text = all_green().replace(MEDIA, f"{before}\n{MEDIA.replace('errors=0', 'errors=1')}")
        r = self.row(text)
        self.assertEqual("fail", r.result)
        self.assertIn("unknown", r.reason)

    def test_the_test_reads_the_control_first_with_the_same_query(self):
        body = fun(LOOK, "    fun media_reads()")
        self.assertIn("MEDIA_CONTROL_FILE", body)
        self.assertLess(body.index('"rt8 look media_control path='), body.index('"rt8 look media_read path='))
        self.assertEqual(2, body.count("mediaRead(File(storage, "))


class LostHeadTest(unittest.TestCase):
    """H-A: with the case's own file saying it started and ended, a trace that lost its head costs only what is read
    from the trace: those parts read «not judged»."""

    def test_held_empty_with_no_whole_trace_is_not_judged(self):
        held = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look held_empty looks_before"))
        text = all_green().replace(held, "rt8 look held_empty looks_before_modify=unknown modify_seen=unknown "
                                         "create_heard=unknown reason=log_lost")
        r = verdicts(text)["held-empty"]
        self.assertEqual(("not_judged", "not_judged"), (r.result, r.red))
        self.assertIn("log_lost", r.reason)


class SelfLookLostTest(unittest.TestCase):
    """H-A: self_look's shell read takes MediaStore's uri from the trace; with the trace's head lost it is not made,
    and the row is «not judged», never green on the tries line alone."""

    def test_no_shell_read_is_not_judged(self):
        text = all_green() + "rt8 look self_look shell_read=not_judged reason=log_lost\n"
        r = verdicts(text)["self-look"]
        self.assertEqual(("not_judged", "not_judged"), (r.result, r.red))
        self.assertIn("log_lost", r.reason)


class TwinFirstFolderTest(unittest.TestCase):
    """H-D: the twin-first phase in a folder of its own, its cleanup checked (removal by inode where the name cannot
    be addressed); a leftover is `not_run reason=leftover`, never a silent start of the main phase."""

    def test_the_twin_first_folder_is_not_the_main_phases(self):
        body = fun(LOOK, "    private fun twinFirst(")
        self.assertNotIn('File(dir, "tw")', body)
        self.assertNotIn('File(dir, "stage/deep")', body)
        self.assertIn("twinFolder(dir)", LOOK)
        self.assertRegex(LOOK, r'private fun twinFolder\(dir: File\): File = File\(dir\.path \+ "-tw"\)')

    def test_the_cleanup_is_checked_and_removes_by_inode(self):
        """§57.3 H4: the shell's try stays (removal by inode) and is logged whole; the leftover is judged by the
        script on what root sees (test_hfix.H4TwinCleanupRunTest), and the main phase is a run of its own."""
        clean = LOOK[LOOK.index("    private fun cleanTwinFolder("):LOOK.index("    private class ShownLog(")]
        self.assertIn("TWIN_CLEANUP", clean)
        self.assertIn("twin_first_cleanup by=shell", clean)
        script = LOOK[LOOK.index("        val TWIN_CLEANUP ="):LOOK.index('""".trimIndent()')]
        self.assertIn("-inum", script)
        self.assertIn("ls -aRi", script)
        self.assertIn('echo "left=', script)
        body = fun(LOOK, "    fun nonutf8() =")
        self.assertIn("cleanTwinFolder(", body)
        self.assertLess(body.index("cleanTwinFolder("), body.index("return@case"))
        self.assertLess(body.index("return@case"), body.index("startWatch(TRIGGERS_BOTH)"))


class RacyRetryTest(unittest.TestCase):
    """§44.2: a result read inside the racy window is not trusted; `analyzer_died` gets no exception. At most one
    more death of the analyzer per freshly written file: the test declares at most 2 and asserts no third once the
    row is skippable; the note at FileScanQueue.kt says so."""

    def test_a_declaration_may_be_at_most(self):
        line = "12-19 11:17:13.000 1 1 I EgtKorinE2E: e2e-declared-fault process=analyzer kind=signal count=2 min=1 " \
               "what=x"
        self.assertEqual([(0, "analyzer", "signal", 2, 1)], ef.declared([line]))
        decl = ef.declared([line])
        one = [("analyzer", "signal", "100", 5)]
        two = one + [("analyzer", "signal", "101", 6)]
        three = two + [("analyzer", "signal", "102", 7)]
        self.assertEqual([], ef.match(one, decl)[0])
        self.assertEqual([], ef.match(two, decl)[0])
        self.assertEqual(1, len(ef.match(three, decl)[0]))
        self.assertEqual(1, len(ef.match([], decl)[0]))

    def test_a_declaration_without_min_uses_its_whole_count(self):
        line = "12-19 11:17:13.000 1 1 I EgtKorinE2E: e2e-declared-fault process=analyzer kind=signal count=2 what=x"
        decl = ef.declared([line])
        self.assertEqual([(0, "analyzer", "signal", 2, 2)], decl)
        self.assertEqual(1, len(ef.match([("analyzer", "signal", "100", 5)], decl)[0]))

    def test_the_kotlin_declaration_logs_the_floor(self):
        body = fun(E2E_KT, "    fun declareFault(")
        self.assertIn("atLeast: Int = count", body)
        self.assertIn("min=$atLeast", body)

    def test_the_crash_test_declares_at_most_two_and_asserts_no_third(self):
        body = fun(E2E, "    fun analyzer_crash_leaves_file_unscanned_with_hash_and_watch_alive(")
        self.assertRegex(body, r'E2e\.declareFault\(\s*"analyzer",\s*FaultKind\.SIGNAL,\s*2,\s*')
        self.assertIn("atLeast = 1", body)
        self.assertNotIn("not retried for the same file", body)
        skippable = body.index("skippableCrashRow(crash)")
        third = body.index("no third")
        self.assertLess(skippable, third)
        self.assertIn("kept.scannedAtMs, again.scannedAtMs", body[third:])
        helper = fun(E2E, "    private fun skippableCrashRow(")
        self.assertIn("while (!row.skippable && offers < RACY_OFFERS)", helper)
        self.assertIn("FileIdentities.RACY_WINDOW_NS", helper)
        self.assertIn("assertTrue(\"the crash file's row may be skipped", helper)

    def test_the_note_states_the_racy_retry(self):
        note = QUEUE[QUEUE.index("A FAILED row by `analyzer_died`"):QUEUE.index("- **A short read**")]
        self.assertIn("racy", note)
        self.assertIn("once more", note)
        self.assertNotRegex(note, r"retried only once the file or the analyzer changes:")

    def test_the_note_says_the_stop_holds_for_a_risk_row_kept_by_the_death(self):
        """Coordinator, with lane A's GAP-1 (director §48): a RISK row kept through an analyzer death (a not-COMPLETE
        re-read of the same bytes carries the old risk, PARTIAL) stops a third death the same way."""
        note = QUEUE[QUEUE.index("A FAILED row by `analyzer_died`"):QUEUE.index("- **A short read**")]
        flat = " ".join(ln.lstrip(" *") for ln in note.splitlines())
        self.assertIn("RISK", flat)
        self.assertIn("PARTIAL", flat)
        self.assertIn("not read again until its bytes or the analyzer change", flat)


if __name__ == "__main__":
    unittest.main()
