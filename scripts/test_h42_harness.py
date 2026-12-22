# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §42.2 and §42.3, the harness lane, read in the instrumented tests and the other app's source
(they run on a device only): each fix of the facts run b26a714 pinned where it lives, so a later edit cannot drop it
in silence. The scripts' own behaviour is run in test_look_rows.py and test_realtime_matrix_h42.py."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files"
LOOK = (TESTS / "LookOracleTest.kt").read_text(encoding="utf-8")
MATRIX = (TESTS / "RealtimeMatrixTest.kt").read_text(encoding="utf-8")
E2E = (TESTS / "FileScanEndToEndTest.kt").read_text(encoding="utf-8")
WRITER = (ROOT / "android/e2e-writer/src/io/github/egt17baa/e2ewriter/WriterProvider.java").read_text(encoding="utf-8")


def fun(source, head):
    """The text of the Kotlin or Java member that starts at [head], to its closing brace at the same indent."""
    start = source.index(head)
    indent = len(head) - len(head.lstrip(" "))
    return source[start:source.index("\n" + " " * indent + "}\n", start)]


class DropperOutcomeTest(unittest.TestCase):
    """H-1: the row with its match is stored before the move into the quarantine ends, so `held=` logged at the
    instant of the outcome read `no` about 250 ms too early. The outcome waits, bounded, for the move; `alert=` is the
    alert of that file (its row's tag or its quarantine row's), not any alert on the channel."""

    def test_held_is_read_after_a_bounded_wait_for_the_move(self):
        body = fun(LOOK, "    private fun dropperOutcome(")
        wait = body.index("HELD_WAIT_MS")
        self.assertLess(body.index("t3Outcome(path)"), wait)
        self.assertLess(wait, body.index("held=${yesNo(held(path))}"))
        self.assertIn("held_wait_ms=", body)
        self.assertRegex(LOOK, r"const val HELD_WAIT_MS = \d[\d_]*L")

    def test_the_alert_is_the_files_own(self):
        self.assertNotIn("fileAlertPosted()", LOOK)
        posted = fun(LOOK, "    private fun fileAlertPosted(path: String)")
        self.assertIn("FileAlerts.pathTag(path)", posted)
        self.assertIn("FileAlerts.quarantineTag(", posted)
        self.assertIn(".tag", posted)


class LookerAnswerTest(unittest.TestCase):
    """H-2: the looker's answer for 6 050 names was larger than a binder transaction, `looker_state` returned null,
    and the `finally`'s `looker_stop` failed the same way and replaced the first failure; settle() and the rows dump
    never ran (§36.2 not judged). The state comes back in pieces, the first failure surfaces, rows are dumped before
    the looker stops, and the other app logs the size of every answer."""

    def test_the_other_app_answers_the_names_in_pieces(self):
        self.assertIn('case "looker_lines":', WRITER)
        lines = fun(WRITER, "        synchronized void lines(")
        self.assertIn("LOOKER_PAGE_MAX", lines)
        self.assertIn('lookerLines(arg, in.getInt("from", 0), in.getInt("count", LOOKER_PAGE_MAX), out);', WRITER)
        state = fun(WRITER, "        synchronized void state(")
        self.assertNotIn('putStringArray("lines"', state)
        self.assertRegex(WRITER, r"LOOKER_PAGE_MAX = \d+;")
        # A stopped looker still answers: the test stops it and then reads its lines.
        stop = fun(WRITER, "    private static void lookerState(")
        self.assertIn("STOPPED.put(", stop)

    def test_the_other_app_logs_the_size_of_each_answer(self):
        self.assertIn('"rt8 look looker_answer method="', WRITER)
        self.assertIn("chars=", WRITER)

    def test_the_test_pages_and_the_first_failure_surfaces(self):
        looker = fun(LOOK, "    private inner class Looker(")
        self.assertIn('call("looker_lines", relative)', looker)
        looked = fun(LOOK, "    private fun looked(")
        self.assertIn("addSuppressed", looked)
        self.assertNotRegex(LOOK, r"finally \{\n\s+looker\.stopWatching\(\)\n\s+dump\(relative, looker\)")
        dump = fun(LOOK, "    private fun dump(")
        self.assertLess(dump.index("dumpRows(relative)"), dump.index("looker.stopWatching()"))
        self.assertLess(dump.index("looker.stopWatching()"), dump.index("looker.lines()"))


class CaseFileTest(unittest.TestCase):
    """H-3: the case's folder is the one the script named (so it can always delete it), and the case's first and last
    lines are also in the app's own file and in the instrumentation's stream: a lost log stream cannot hide them."""

    def test_the_case_uses_the_scripts_folder_and_writes_its_own_file(self):
        case = fun(LOOK, "    private fun case(")
        self.assertIn("args.getString(DIR_ARGUMENT)", case)
        self.assertIn("CASE_FILE", case)
        self.assertIn("pid=${android.os.Process.myPid()}", case)
        self.assertLess(case.index('"case=$name config=$config dir=$relative'), case.index("body(relative)"))
        self.assertIn('"end case=$name', case)
        self.assertIn('const val DIR_ARGUMENT = "e2eLookDir"', LOOK)
        self.assertIn('startsWith("Download/egtkorin-look-")', case)

    def test_the_lines_the_script_needs_go_into_the_instrumentations_stream_too(self):
        mark = fun(LOOK, "    private fun mark(")
        self.assertIn("Instrumentation.REPORT_KEY_STREAMRESULT", mark)
        self.assertIn("sendStatus(", mark)
        case = fun(LOOK, "    private fun case(")
        self.assertIn('mark("rt8 look case=$name config=$config dir=$relative', case)
        self.assertIn('mark("rt8 look end case=$name")', case)
        nonutf8 = fun(LOOK, "    fun nonutf8() =")
        self.assertIn('mark("rt8 look nonutf8 pid=', nonutf8)
        self.assertIn('mark(\n                    "rt8 look nonutf8 shell=', nonutf8)


class ClaimWaitTest(unittest.TestCase):
    """H-8, H-9: a recovery that meets a folder changed within X defers it and the watch reads PARTIAL for up to 3 s,
    as designed (§25.3.4). The two tests wait for the claim, bounded, as row 7 does; the product does not change."""

    def test_the_crash_test_waits_for_the_watchs_mode(self):
        body = fun(E2E, "    fun analyzer_crash_leaves_file_unscanned_with_hash_and_watch_alive(")
        self.assertNotIn('assertEquals("the watch\'s mode", modeBefore, graph.fileWatch.mode.value)', body)
        self.assertRegex(body, r"E2e\.waitUntil\(\s*\"the watch's mode back to \$modeBefore[^\n]*\n?[^\n]*MODE_BACK_MS")
        self.assertIn("graph.fileWatch.mode.value == modeBefore", body)

    def test_row_11_waits_for_the_claim_before_the_arrival(self):
        for head in ("    fun row11_messaging_folders() =", "    fun row11b_messaging_folder_made_while_watching() ="):
            body = fun(MATRIX, head)
            self.assertLess(body.index("awaitNoticesHandled()"), body.index("arrive {"), head)
        handled = fun(MATRIX, "        fun awaitNoticesHandled() {")
        self.assertIn("awaitClaim(true, boundMs, null)", handled)  # the FileObserver alone
        self.assertLess(handled.index("notice_recorded_ms="), handled.index("awaitBack("))

    def test_row_11_judges_the_first_claim_before_its_own_notice(self):
        """Director decisions-7 §142.4: a notice would mend a folder left out before the row looks. Whole statements,
        in order and with nothing between them, so that neither a branch nor a walk asked for earlier slips in."""
        body = fun(MATRIX, "    fun row11_messaging_folders() =")
        self.assertIn("            val folders = MESSAGING.map { prepareFolder(it) }\n"
                      "            startWatch { first -> assertNoFolderUnwatched(first, folders) }\n            // ", body)
        judge = fun(MATRIX, "        fun assertNoFolderUnwatched(")
        self.assertIn("            val deaf = folders.filterNot(InotifyProbe::watching)\n"  # the kernel first (§145.7)
                      "            val unwatched = folders.filter { it.path !in first.folders }\n", judge)
        for what in ("unwatched", "deaf"):
            self.assertRegex(judge, r"\n            assertTrue\(\n[^\n]*\n                %s\.isEmpty\(\),\n            \)" % what)
        for branch in ("if (", "return", "home()", "coverage", "||", "/*"):
            self.assertNotIn(branch, judge)
        start = fun(MATRIX, "    private fun startWatch(atFirstClaim: (FilesModuleState) -> Unit = {}) {")
        self.assertIn("\n        awaitStartWindow()\n        atFirstClaim(awaitClaim(true, STEP_TIMEOUT_MS, null))\n", start)
        wait = fun(MATRIX, "    private fun awaitClaim(")
        self.assertTrue(wait.endswith("            read = home().value.files\n            Claim.of(read).shown == shown\n"
                                      "        }\n        return read"))

    def test_row_7_waits_for_what_the_watch_records_of_the_delete(self):
        """Director decisions-7 §139.3: never the claim from before the delete."""
        body = fun(MATRIX, "    fun row07_folder_deleted_and_recreated() =")
        self.assertLess(body.index("deleteAndAwaitBack(dir)"), body.index("arrive {"))
        steps = fun(MATRIX, "        fun deleteAndAwaitBack(")
        order = ["{ !covers(dir) && dir.path !in home().value.files.folders }", "delete_recorded_ms=", "awaitBack("]
        self.assertEqual(sorted(order, key=steps.index), order)
        back = fun(MATRIX, "        private fun awaitBack(")
        self.assertLess(back.index("RECOVERY_CAUGHT_UP"), back.index("claimNow().shown }"))


class PositiveControlTimingTest(unittest.TestCase):
    """H-4: the positive control is a race; when it sees no stuck file, the ms from each create to its stat say
    whether the looker's read came before the write. Written by the other app into its own file."""

    def test_the_looker_times_each_stat_from_the_files_create(self):
        burst = fun(WRITER, "    private static int lookedBurst(")
        self.assertIn("pc-timing.txt", WRITER)
        self.assertIn("create_to_stat_us=", burst + fun(WRITER, "    private static String timing("))
        self.assertIn("stat_before_close=", WRITER)
        self.assertIn('answer.putString("timing"', burst)


class MediaReadsTest(unittest.TestCase):
    """media_reads: the shell's query by `_data` found no row for any stuck file (ids none, nothing read). Asked from
    inside an app instead, the test's instrumentation, with the query's outcome and errors logged."""

    def test_the_instrumented_test_queries_and_reads_each_listed_file(self):
        body = fun(LOOK, "    fun media_reads()")
        self.assertIn("MEDIA_PATHS_FILE", body)
        read = fun(LOOK, "    private fun mediaRead(")
        self.assertIn("MediaStore.Files.getContentUri(", read)
        self.assertIn("contentBytes(ContentUris.withAppendedId(files, it))", read)
        self.assertIn("openInputStream(uri)", fun(LOOK, "    private fun contentBytes("))
        for key in ("id=", "media_size=", "bytes=", "sha=", "query_rows=", "error="):
            self.assertIn(key, read, key)
        self.assertIn("MEDIA_READS_FILE", body)


class StuckRestartTest(unittest.TestCase):
    """§42.1, the device check for P-1: the rows of stuck_watched's folder again, dumped by a new EgtKorin process
    that has started, watched and passed over the folder."""

    def test_a_new_process_passes_and_dumps_the_same_folders_rows(self):
        body = fun(LOOK, "    fun stuck_restart() =")
        self.assertIn('case("stuck_restart")', body)
        self.assertIn("graph.periodicFileCheck()", body)
        self.assertLess(body.index("graph.periodicFileCheck()"), body.index("dumpRows(relative)"))
        # Review h42 I-2: the line now starts with how the pass ended, through mark().
        self.assertIn("rt8 look stuck_restart settled=", body)


if __name__ == "__main__":
    unittest.main()
