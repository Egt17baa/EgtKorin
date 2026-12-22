# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The fix round of review-h42 (NOT APPROVED 0/3/8): a row never goes green without the evidence it claims. An
answer that is an error or no cursor is not an answer (I-1); a pass that did not settle or a 15-minute check that did
not end is not judged (I-2); a control whose listings did not compare every two-write file established nothing about
a frozen prefix (I-3); and the minors m-1 to m-8. The reviewer's three probes (P1, P2, P3) are run here as tests."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_oracle as lo  # noqa: E402
import look_rows as lr  # noqa: E402
from test_h42_harness import E2E, LOOK, MATRIX, fun  # noqa: E402
from test_look_rows import all_green, verdicts  # noqa: E402

READS = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look stuck_watched media_reads="))
PC = next(ln for ln in all_green().splitlines() if ln.startswith("look case=pc config=control "))
TRY = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look pc app_running="))
WATCHED_OUT = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look outcome case=stuck_watched "))
RESTART_OUT = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look outcome case=stuck_restart "))
SCRIPT = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")


def member(source, head):
    """[fun]'s text, cut at the next member at the same indent: a test written `= case(…) { … }` has no closing brace
    of its own at that indent, and [fun] would run on into the members after it."""
    body = fun(source, head)
    end = re.compile(r"\n\n    \S").search(body, len(head))
    return body[:end.start()] if end else body


def media_line(path, query_rows, ident, error):
    return (f"rt8 look stuck_watched media_read path={path} row=FAILED where=judged query_rows={query_rows} id={ident} "
            f"media_size=none bytes=none sha=none error={error} sha_match=no")


class MediaReadsAnswerTest(unittest.TestCase):
    """I-1: an answer is a line with `error=-` and `query_rows>=0`; `query_rows=0` (MediaStore has no row) is one."""

    def row(self, text):
        return verdicts(text)["media-reads"]

    def test_probe_p1_every_query_failed_is_not_green(self):
        """The reviewer's probe P1, on 7b489e7 `(True, '')`."""
        # §44.5 n-4: with the control passing (without it the row is «not established», not green either).
        text = ("rt8 look stuck_watched media_control path=d/ok.txt query_rows=1 id=3 media_size=32 bytes=32 sha=a "
                "error=- sha_match=yes control=passed\n"
                + media_line("d/f-1.txt", -1, "none", "SecurityException:no_access") + "\n"
                "rt8 look stuck_watched media_reads=1 asked=1 renamed=0 ids=0 match=0 junit=ok\n")
        ok, why = lr._media_reads(text)
        self.assertFalse(ok)
        self.assertIn("unknown", why)

    def test_a_path_with_an_error_or_no_cursor_is_red(self):
        total = READS.replace("media_reads=40 asked=40", "media_reads=1 asked=1").replace("app_asked=40", "app_asked=1")
        for answer in (media_line("d/f-1.txt", 1, "7", "SecurityException:no_access"),
                       media_line("d/f-1.txt", -1, "none", "-")):
            r = self.row(all_green().replace(READS, answer + "\n" + total))
            self.assertEqual(("fail", "not_predicted"), (r.result, r.red), answer)
            self.assertIn("unknown: 1 paths with an error or no cursor", r.reason)

    def test_the_scripts_counts_of_errors_and_no_cursor_are_judged(self):
        for field in ("errors", "no_cursor"):
            r = self.row(all_green().replace(READS, READS.replace(f"{field}=0", f"{field}=2")))
            self.assertEqual("fail", r.result, field)
            self.assertIn(f"{field}=2", r.reason)
            r = self.row(all_green().replace(READS, READS.replace(f" {field}=0", "")))
            self.assertEqual("fail", r.result, field)
            self.assertIn("unknown", r.reason)

    def test_no_row_in_mediastore_is_an_answer(self):
        total = READS.replace("media_reads=40 asked=40", "media_reads=1 asked=1").replace("app_asked=40", "app_asked=1")
        r = self.row(all_green().replace(READS, media_line("d/f-1.txt", 0, "none", "-") + "\n" + total))
        self.assertEqual("pass", r.result, r.reason)


class MediaPushTest(unittest.TestCase):
    """m-7: the paths' push to the app and the app's own count are logged; a failed push is red, and says so."""

    def row(self, new):
        return verdicts(all_green().replace(READS, new))["media-reads"]

    def test_a_failed_push_is_red_and_named(self):
        r = self.row(READS.replace("push=0", "push=1"))
        self.assertEqual("fail", r.result)
        self.assertIn("the paths' push failed (push=1)", r.reason)
        r = self.row(READS.replace(" push=0", ""))
        self.assertEqual("fail", r.result)

    def test_a_failed_push_is_named_before_the_paths_it_left_unanswered(self):
        none = "rt8 look stuck_watched media_read path=d/f-1.txt row=FAILED where=judged answer=none"
        total = READS.replace("media_reads=40", "media_reads=0").replace("push=0", "push=1")
        r = self.row(none + "\n" + total)
        self.assertIn("the paths' push failed (push=1)", r.reason)
        # A path with no line at all is no answer, not an error.
        r = self.row(none + "\n" + READS.replace("media_reads=40", "media_reads=39"))
        self.assertIn("a path asked has no answer", r.reason)

    def test_the_app_must_have_been_asked_what_the_script_asked(self):
        r = self.row(READS.replace("app_asked=40", "app_asked=0"))
        self.assertEqual("fail", r.result)
        self.assertIn("app_asked=0", r.reason)


class SettledTest(unittest.TestCase):
    """I-2: the stuck rows are judged only over rows dumped after the pass settled; `stuck-restart` also needs the
    15-minute check to have run to its end (`periodic=true`)."""

    def test_probe_p2_a_settle_timeout_and_an_unfinished_check_are_not_green(self):
        """The reviewer's probe P2: on 7b489e7 `(True, '')` with `rt8 look settle timeout` and `periodic=false`."""
        raw = "rt8 look settle timeout\nrt8 look stuck_restart pid=933 periodic=false rows=7050 complete_empty=0"
        text = all_green().replace(RESTART_OUT, raw)
        ok, why = lr._stuck_restart(text)
        self.assertFalse(ok)
        self.assertIn("not judged", why)
        text = all_green().replace(RESTART_OUT, RESTART_OUT.replace("settled=ok periodic=true",
                                                                    "settled=timeout periodic=false"))
        ok, why = lr._stuck_restart(text)
        self.assertFalse(ok)
        self.assertIn("settled=timeout", why)

    def test_stuck_restart_needs_both(self):
        for new in ("settled=timeout periodic=true", "settled=ok periodic=false", "settled=ok periodic=unknown"):
            r = verdicts(all_green().replace(RESTART_OUT, RESTART_OUT.replace("settled=ok periodic=true", new)))
            self.assertEqual(("fail", "not_predicted"), (r["stuck-restart"].result, r["stuck-restart"].red), new)
            self.assertIn("not judged", r["stuck-restart"].reason)

    def test_the_stuck_watched_rows_need_its_pass_settled(self):
        for text in (all_green().replace(WATCHED_OUT, WATCHED_OUT.replace("settled=ok", "settled=timeout")),
                     all_green().replace(WATCHED_OUT + "\n", "")):
            got = verdicts(text)
            for rid in ("stuck-watched", "stuck-renamed"):
                self.assertEqual("fail", got[rid].result, rid)
                self.assertIn("not judged", got[rid].reason, rid)
            self.assertEqual("pass", got["t2"].result)


class SettledSourceTest(unittest.TestCase):
    """I-2 where the facts are made: settle() does not swallow its timeout, and the outcome goes through mark()."""

    def test_settle_says_its_timeout_through_mark_and_keeps_it(self):
        body = fun(LOOK, "    private fun settle(")
        self.assertNotIn('onFailure { log("rt8 look settle timeout") }', body)
        self.assertIn('mark("rt8 look settle timeout', body)
        self.assertIn("settleTimeouts", body)

    def test_stuck_restart_marks_settled_periodic_and_rescanned(self):
        body = member(LOOK, "    fun stuck_restart() =")
        self.assertIn('mark(\n                "rt8 look stuck_restart settled=', body)
        mark = body[body.index('mark(\n                "rt8 look stuck_restart settled='):]
        for key in ("settled=", "periodic=$periodic", "rescanned="):
            self.assertIn(key, mark, key)
        self.assertIn("scannedAtMs", body)
        self.assertIn("getStartElapsedRealtime()", body)

    def test_stuck_watched_marks_settled(self):
        self.assertIn('mark("rt8 look stuck_watched settled=', member(LOOK, "    fun stuck_watched() ="))

    def test_the_script_takes_the_outcome_from_the_stream_first(self):
        body = re.search(r"^outcome\(\) \{.*?^\}$", SCRIPT, re.M | re.S).group(0)
        self.assertLess(body.index("stream"), body.index("trace"))
        self.assertIn("rt8 look outcome case=", body)
        self.assertRegex(SCRIPT, r"(?m)^\s+outcome stuck_restart ")
        self.assertRegex(SCRIPT, r'(?m)^\s+if \[ "\$1" = stuck_watched \]; then outcome ')


class TwoComparedTest(unittest.TestCase):
    """I-3, m-6: the control's line says how many two/ files both listings compared and which stuck files are two/'s;
    `frozen-prefix` (and 8c when only two/ files proved it) needs every file the writer made under two/ compared."""

    @staticmethod
    def line(fuse, lower=None):
        lower = lower or {"d/f-0.txt": (30, "a"), "d/two/p-0.txt": (40, "b"), "d/two/p-1.txt": (40, "c")}
        r = lo.compare(lower, fuse, {}, {}, want_rows=False)
        return lo.line("pc", "control", r, expect_stuck=True)

    def test_the_oracle_counts_the_two_files_in_both_listings(self):
        line = self.line({"d/f-0.txt": (0, "x"), "d/two/p-0.txt": (40, "b")})
        self.assertIn(" two_compared=1 ", line + " ")
        line = self.line({"d/f-0.txt": (0, "x"), "d/two/p-0.txt": (40, "b"), "d/two/p-1.txt": (40, "c")})
        self.assertIn(" two_compared=2 ", line + " ")

    def test_m6_the_stuck_two_files_are_said_apart(self):
        line = self.line({"d/f-0.txt": (30, "a"), "d/two/p-0.txt": (0, "e"), "d/two/p-1.txt": (40, "c")})
        self.assertIn(" stuck_two=1 ", line + " ")
        self.assertIn("stuck_two_all=d/two/p-0.txt:0/40", line)
        line = self.line({"d/f-0.txt": (0, "x"), "d/two/p-0.txt": (40, "b"), "d/two/p-1.txt": (40, "c")})
        self.assertIn(" stuck_two=0", line)
        self.assertNotIn("stuck_two_all=", line)

    def test_probe_p3_nothing_compared_is_not_green(self):
        """The reviewer's probe P3: `files=0 … frozen=0`, and the f- files only, no two/ file compared: green, green on
        7b489e7."""
        empty = ("look case=pc config=control files=0 stuck=0 row_diff=0 missing=0 stuck_modify=0 stuck_no_modify=0 "
                 "stuck_no_events=0 verdict=red control=positive oracle=unproven frozen=0")
        ok, why = lr._frozen(all_green().replace(PC, empty))
        self.assertFalse(ok)
        f_only = ("look case=pc config=control files=5000 stuck=40 row_diff=0 missing=0 stuck_modify=0 "
                  "stuck_no_modify=40 stuck_no_events=0 verdict=green control=positive oracle=proven frozen=0")
        got = verdicts(all_green().replace(PC, f_only))
        self.assertEqual("not_judged", got["frozen-prefix"].result)
        self.assertEqual("fail", got["8c"].result)
        got = verdicts(all_green().replace(PC, f_only + " two_compared=0 stuck_two=0"))
        # Director decisions-7 §45.5: «not established» is «not judged», neither red nor green.
        self.assertEqual("not_judged", got["frozen-prefix"].result)
        self.assertIn("two/ compared 0 of 500", got["frozen-prefix"].reason)
        # 8c rests on the f- files here: a stuck file is a stuck file.
        self.assertEqual("pass", got["8c"].result, got["8c"].reason)

    def test_two_compared_must_be_the_writers_files_on_every_try(self):
        short = PC.replace("two_compared=500", "two_compared=499")
        r = verdicts(all_green().replace(PC, short))["frozen-prefix"]
        self.assertEqual("not_judged", r.result)
        self.assertIn("two/ compared 499 of 500", r.reason)
        # Try 1 whole, try 2 short: the second try established nothing.
        second = TRY.replace("app_running=no", "app_running=no try=2")
        text = all_green().replace(PC, PC + "\n" + second + "\n" + short)
        self.assertEqual("not_judged", verdicts(text)["frozen-prefix"].result)
        # The writer made none: nothing to compare.
        none = TRY.replace("prefix=files=500", "prefix=files=0")
        text = all_green().replace(TRY, none).replace(PC, PC.replace("two_compared=500", "two_compared=0"))
        self.assertEqual("not_judged", verdicts(text)["frozen-prefix"].result)

    def test_8c_proved_by_two_files_only_needs_them_all_compared(self):
        two_only = PC.replace("stuck_two=0", "stuck_two=12")
        self.assertEqual("pass", verdicts(all_green().replace(PC, two_only))["8c"].result)
        r = verdicts(all_green().replace(PC, two_only.replace("two_compared=500", "two_compared=40")))["8c"]
        self.assertEqual("fail", r.result)
        self.assertIn("two/ compared 40 of 500", r.reason)


class MinorPinsTest(unittest.TestCase):
    def test_m1_mode_before_is_realtime_when_the_service_watches(self):
        body = fun(E2E, "    fun analyzer_crash_leaves_file_unscanned_with_hash_and_watch_alive(")
        wait = body.index("graph.fileWatch.mode.value == WatchMode.REALTIME")
        self.assertLess(body.index("val ownerBefore"), wait)
        self.assertLess(wait, body.index("val modeBefore"))
        self.assertIn("if (ownerBefore == WatchOwner.SERVICE)", body[:wait])

    def test_m2_the_wait_for_the_mode_is_not_swallowed(self):
        body = fun(E2E, "    fun analyzer_crash_leaves_file_unscanned_with_hash_and_watch_alive(")
        self.assertNotIn("runCatching", body)
        self.assertNotIn("catch (", body)

    def test_m3_the_alert_needs_both_its_channel_and_its_tag(self):
        posted = fun(LOOK, "    private fun fileAlertPosted(path: String)")
        self.assertIn(".any { it.notification.channelId == FileAlerts.CHANNEL && it.tag in tags }", posted)

    def test_m8_row_11_reads_the_coverage_after_the_claim(self):
        body = fun(MATRIX, "    fun row11_messaging_folders() =")
        # The wait ends with the claim back: awaitNoticesHandled() calls awaitBack(), whose last wait is the claim.
        self.assertIn("awaitBack(", fun(MATRIX, "        fun awaitNoticesHandled()"))
        back = fun(MATRIX, "        private fun awaitBack(")
        self.assertLess(back.index("RECOVERY_CAUGHT_UP"), back.index("{ claimNow().shown }"))
        self.assertLess(body.index("awaitNoticesHandled()"), body.index("graph.fileWatch.coverage.value"))
        self.assertLess(body.index("graph.fileWatch.coverage.value"), body.index("arrive {"))

    def test_m4_the_main_buffer_falls_back_to_16m(self):
        body = re.search(r"^buffers\(\) \{.*?^\}$", SCRIPT, re.M | re.S).group(0)
        self.assertLess(body.index("-b main -G 64M"), body.index("-b main -G 16M"))
        self.assertIn("main=", body)


class SettleRevertsTest(unittest.TestCase):
    """Re-review n-1: the two Kotlin reverts of I-2 that passed every test (settledWord() always «ok»; the count of
    timeouts never raised) are pinned."""

    def test_a_timeout_is_counted(self):
        body = fun(LOOK, "    private fun settle(")
        self.assertRegex(body, r"\.onFailure \{\n\s+settleTimeouts\+\+\n")

    def test_settled_is_ok_only_with_no_timeout(self):
        self.assertIn('private fun settledWord() = if (settleTimeouts == 0) "ok" else "timeout"', LOOK)


class PeriodicRanTest(unittest.TestCase):
    """Re-review n-3: PeriodicFileCheck.run() answers true without any pass when «Acceso a todos los archivos» is
    missing (right for WorkManager; the product records no run then). `periodic=true` alone is no evidence that a pass
    ran: stuck-restart also needs the check's own run stamp written by this call (`stamped=yes`) and access read just
    before it (`access=yes`)."""

    def row(self, new):
        return verdicts(all_green().replace(RESTART_OUT, new))["stuck-restart"]

    def test_access_missing_true_with_no_pass_is_not_judged(self):
        r = self.row(RESTART_OUT.replace("stamped=yes access=yes", "stamped=no access=no"))
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("not judged", r.reason)
        self.assertIn("stamped=no", r.reason)

    def test_each_piece_of_evidence_is_needed(self):
        for old, new in (("stamped=yes", "stamped=no"), ("access=yes", "access=no"), (" stamped=yes", ""),
                         (" access=yes", "")):
            r = self.row(RESTART_OUT.replace(old, new))
            self.assertEqual("fail", r.result, new)
            self.assertIn("not judged", r.reason, new)

    def test_the_test_reads_the_stamp_around_the_check_and_access_before_it(self):
        body = member(LOOK, "    fun stuck_restart() =")
        check = body.index("graph.periodicFileCheck()")
        self.assertLess(body.index("graph.storageAccess.check()"), check)
        self.assertLess(body.rindex("graph.periodicChecks.read()", 0, check), check)
        self.assertGreater(body.rindex("graph.periodicChecks.read()"), check)
        # The stamp is this call's: another than before it, and written after the call started.
        self.assertIn("val stamped = stampAfter != null && stampAfter != stampBefore && "
                      "stampAfter.elapsedMs >= checkStartedMs", body)
        self.assertLess(body.index("val checkStartedMs = SystemClock.elapsedRealtime()"), check)
        self.assertGreater(body.index("val stampAfter ="), check)
        mark = body[body.index('mark(\n                "rt8 look stuck_restart settled='):]
        self.assertIn("stamped=${yesNo(stamped)}", mark)
        for key in ("stamped=", "access="):
            self.assertIn(key, mark, key)


class WatchCaughtUpTest(unittest.TestCase):
    """Re-review n-2: «settled» for stuck_watched also means the watch's own pass ended: the queue idle and the watch
    no longer behind (`coverage.behind`: true from the watch's start, and after any possible loss, until a recovery pass
    that started after it ends clean)."""

    def test_the_rows_need_the_watch_caught_up(self):
        for new in (WATCHED_OUT.replace("watch=caught_up", "watch=behind"),
                    WATCHED_OUT.replace(" watch=caught_up", "")):
            got = verdicts(all_green().replace(WATCHED_OUT, new))
            for rid in ("stuck-watched", "stuck-renamed"):
                self.assertEqual("fail", got[rid].result, (rid, new))
                self.assertIn("not judged", got[rid].reason, rid)

    def test_settle_can_wait_for_the_watch_and_stuck_watched_asks_it(self):
        body = fun(LOOK, "    private fun settle(")
        wait = body[body.index("E2e.waitUntil("):body.index("}.onFailure")]
        self.assertRegex(wait, r"val busy =[^}]*\|\|\s*\(watchCaughtUp && graph\.fileWatch\.coverage\.value\.behind\)")
        watched = member(LOOK, "    fun stuck_watched() =")
        self.assertIn("settle(watchCaughtUp = true)", watched)
        self.assertNotRegex(watched, r"\bsettle\(\)")
        self.assertIn("watch=", watched[watched.index('mark("rt8 look stuck_watched settled='):])


if __name__ == "__main__":
    unittest.main()
