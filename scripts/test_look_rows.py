#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for look_rows.py (review I-2): every case of the look phase becomes a matrix row that can fail the job; a case
that did not run, a red oracle, a JUnit failure or a dead process is a failed row, never a pass."""
import sys
import re
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_rows as lr  # noqa: E402

GREEN = "files=5000 stuck=0 row_diff=0 missing=0 stuck_modify=0 stuck_no_modify=0 stuck_no_events=0 verdict=green"
RED = "files=5000 stuck=3 row_diff=3 missing=0 stuck_modify=0 stuck_no_modify=3 stuck_no_events=0 verdict=red"
# Review h42 I-3, m-6: the control's line says how many two-write files under two/ both listings compared and how many
# of its stuck files are two/'s.
PROVEN = (GREEN.replace("stuck=0", "stuck=12") + " control=positive oracle=proven frozen=0 two_compared=500 "
          "stuck_two=0")
UNPROVEN = (GREEN.replace("verdict=green", "verdict=red") + " control=positive oracle=unproven frozen=0 "
            "two_compared=500 stuck_two=0")
OBSERVERS = ("rt8 look observers paths={p} sdk=37 same_inode=yes alone=yes both_first=no both_second=yes "
             "after_stop_first={h} fresh=yes")
NONUTF8 = ("look nonutf8 build={b} pid_before=411 pid_after={a} jni_errors={j} unread=4 twin_first_by=rule log_lost=no "
           "crashed=no junit=ok checkjni=1/1")
JUDGED = ("build=not-debuggable rt8 look nonutf8 shell=written listed_utf16=0078002ddbbadfb400780074 alive=yes "
          "twin_first=written first_triggers=file-observer grace_first_ms=12000 shown_before_first=yes "
          "shown_twin_first=no "
          "shown_before=yes grace_ms=6000 shown_watch=no twin=written shown_twin_after=no shown_twin=no "
          "twin_deleted=yes left_after_delete=1 shown_twin_deleted=no full_completed=yes shown_full=no "
          "bytes_open=yes bytes_row=COMPLETE/NO_MATCH bytes_sha=yes bytes_held=no "
          "pid_end=411")

# The line (look_oracle.py --stuck-not-complete --apart renamed), all green.
STUCK = ("files=7050 stuck=40 stuck_judged=37 stuck_complete=0 stuck_no_row=0 missing=0 stuck_apart=3 "
         "apart_complete=0 apart_no_row=0 apart_verdict=green verdict=green proven=yes "
         "stuck_all=d/f-1.txt:0/32:FAILED apart_all=d/renamed/f-2.txt:0/32:FAILED")
HELD_EMPTY = "rt8 look held_empty looks_before_modify=0 modify_seen=yes create_heard=yes"


def all_green():
    """A look.txt where every case passed."""
    lines = [
        "rt8 look sdk sdk=36 release=16",
        "rt8 look t0 app_running=no",
        f"look case=t0 config=control {GREEN.replace('row_diff=0 ', 'row_diff=0 ')}",
        "rt8 look pc app_running=no looked=5000 prefix=files=500,stat=500,between=498,stat_zero=0,stat_first=498",
        f"look case=pc config=control {PROVEN}",
        "rt8 look isdir sdk=37 create=true",
        "rt8 look case=isdir config=none dir=-",
    ]
    for case, config in lr.ORACLE_CASES.values():
        if case == "save_as":
            continue
        lines.append(f"rt8 look case={case} config={config} dir=Download/x")
        lines.append(f"look case={case} config={config} {GREEN}")
    # M-10: the «Guardar como» pattern, three bursts of 6 pauses x 20 files.
    lines.append("rt8 look case=save_as config=both dir=Download/x")
    for burst in (1, 2, 3):
        lines.append(f"rt8 look save_as burst={burst} written=120 pauses=0,1000,2900,3100,5900,6100 reopen_ms=500")
    lines.append(f"look case=save_as config=both {GREEN.replace('files=5000', 'files=360')}")
    # The files whose trace shows an EgtKorin look between the reopen and the first write; the pass settled.
    lines.append("rt8 look save_as in_window=60 files=360 modify_read_empty=0 in_window_by_pause=500:0,1000:0,"
                 "2900:0,3100:20,5900:20,6100:20 gap_ms_by_pause=500:1,1000:501,2900:2401,3100:2601,5900:5401,"
                 "6100:5601")
    # hz fix 2 (Nm-3): the rows the case's own dump holds.
    lines.append("rt8 look save_as dump_rows=360")
    lines.append("rt8 look outcome case=save_as by=stream settled=ok watch=caught_up")
    # The stuck files judged three times (the case folder, `renamed/`, and again by a new process), and the reads
    # through MediaStore asked from inside an app.
    stuck = STUCK
    lines = [ln if not ln.startswith("look case=stuck_watched config=both ")
             else f"look case=stuck_watched config=both {stuck}" for ln in lines]
    lines.append("rt8 look stuck_restart state started=yes ended=yes pid=911 by=file pid_before=411 pid_after=911 "
                 "new_process=yes")
    lines.append(f"look case=stuck_restart config=both {stuck}")
    # Review h42 I-2: how each pass ended, from the instrumentation's stream (mark()).
    # Review h42-fix n-2: the watch's own pass caught up too; n-3: the 15-minute check's own run stamp, and access.
    lines.append("rt8 look outcome case=stuck_watched by=stream settled=ok watch=caught_up")
    lines.append("rt8 look outcome case=stuck_restart by=stream settled=ok periodic=true stamped=yes access=yes "
                 "rescanned=7050 pid=911 rows=7050 complete_empty=0")
    # Review h42 I-1, m-7: answers only with no error and a cursor; the push of the paths and the app's own count.
    # The control query on a file that is not stuck, same process, same query, passed.
    lines.append("rt8 look stuck_watched media_control path=d/ok.txt query_rows=1 id=3 media_size=32 bytes=32 "
                 f"sha={'a' * 64} error=- sha_match=yes control=passed")
    lines.append("rt8 look stuck_watched media_reads=40 asked=40 errors=0 no_cursor=0 renamed=3 ids=40 match=40 "
                 "push=0 app_asked=40 junit=ok read_failed=0 control=passed")
    # 0 COMPLETE rows with size 0 in every rows dump of the run; each dump as many rows as its case
    # logged.
    lines.append("rt8 look complete_empty dumps=19 rows=171290 complete_empty=0 empty_dumps=0 unproven_dumps=0")
    lines.append("rt8 look t3 seen_ms=3400 outcome_ms=4100 bound_ms=60000 x_ms=3000 row=COMPLETE/68/true "
                 "verdict=KNOWN_MALWARE alert=yes held=yes")
    lines.append("rt8 look self_look tries=37 stuck=yes stat_size=0 file=Download/x/self-look-36.com")
    for key in ("dropper_late", "dropper_append", "held_empty"):
        lines.append(f"rt8 look {key} outcome_ms=4200 bound_ms=13000 x_ms=3000 row=COMPLETE/68/true "
                     "verdict=KNOWN_MALWARE alert=yes held=yes")
    lines.append(HELD_EMPTY)
    for case, config in lr.ORACLE_CASES.values():
        lines.append(f"rt8 look arrivals case={case} config={config} unexplained_events=0 stored_file=0")
    lines.append(NONUTF8.format(b="not-debuggable", a="411", j="0"))
    lines.append(JUDGED)
    lines.append(OBSERVERS.format(p="one", h="yes"))
    lines.append(OBSERVERS.format(p="two", h="yes"))
    for case in lr.PREMISE_ROWS.values():
        lines.append(f"rt8 look premise case={case} broken=0")
    return "\n".join(lines) + "\n"


def verdicts(text):
    return {r.id: r for r in lr.judge(text)}


class EveryRowTest(unittest.TestCase):
    def test_every_case_has_a_row_and_all_pass(self):
        rows = verdicts(all_green())
        self.assertEqual(set(lr.ROW_IDS), set(rows))
        failed = {k: v.reason for k, v in rows.items() if v.result != "pass"}
        self.assertEqual({}, failed)

    def test_the_row_lines_are_what_the_table_reads(self):
        line = lr.judge(all_green())[0].line()
        self.assertRegex(line, r"^LookOracleTest row=\S+ result=pass ms=- bound=- triggers=both red=- reason=$")

    def test_an_empty_look_file_fails_every_row_as_not_run(self):
        rows = verdicts("")
        self.assertEqual(set(lr.ROW_IDS), set(rows))
        for r in rows.values():
            self.assertEqual("fail", r.result, r.id)
            self.assertIn("not run", r.reason, r.id)


class OracleCaseTest(unittest.TestCase):
    def test_a_red_oracle_line_fails_its_row(self):
        for rid, (case, config) in lr.ORACLE_CASES.items():
            if case in ("stuck_watched", "save_as"):
                continue  # its own line and its own test (below; test_save_as.py)
            text = all_green().replace(f"look case={case} config={config} {GREEN}",
                                       f"look case={case} config={config} {RED}")
            r = verdicts(text)[rid]
            self.assertEqual("fail", r.result, rid)
            self.assertIn("stuck=3", r.reason, rid)

    def test_a_junit_failure_fails_the_row_even_with_a_green_oracle(self):
        text = all_green() + "look case=never_closed config=both junit=failed\n"
        self.assertEqual("fail", verdicts(text)["t3"].result)

    def test_t3_needs_the_held_file_seen_within_its_bound(self):
        text = all_green().replace("seen_ms=3400", "seen_ms=-1")
        self.assertEqual("fail", verdicts(text)["t3"].result)

    def test_t3_needs_its_outcome_held_or_detected_and_alerted(self):
        """Complete and silent is a red; quarantined, or (move refused) the detection row
        and its alert, is green."""
        t3 = "rt8 look t3 seen_ms=3400 outcome_ms=4100 bound_ms=60000 x_ms=3000 row=COMPLETE/68/true " \
             "verdict=KNOWN_MALWARE alert=yes held=yes"
        silent = t3.replace("outcome_ms=4100", "outcome_ms=-1").replace("alert=yes", "alert=no") \
            .replace("held=yes", "held=no")
        r = verdicts(all_green().replace(t3, silent))["t3"]
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("held=no", r.reason)
        refused = t3.replace("held=yes", "held=no")
        self.assertEqual("pass", verdicts(all_green().replace(t3, refused))["t3"].result)
        unmatched = refused.replace("verdict=KNOWN_MALWARE", "verdict=NO_MATCH")
        self.assertEqual("fail", verdicts(all_green().replace(t3, unmatched))["t3"].result)
        old = "rt8 look t3 seen_ms=3400 bound_ms=60000 x_ms=3000 row=COMPLETE/68/true held=no"
        self.assertEqual("fail", verdicts(all_green().replace(t3, old))["t3"].result, "no outcome logged")

    def test_a_case_that_could_not_run_fails_as_not_run(self):
        text = all_green().replace(f"look case=writers config=both {GREEN}",
                                   "look case=writers config=both verdict=not_run reason=no_adb_root")
        r = verdicts(text)["t2"]
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)
        self.assertIn("no_adb_root", r.reason)

    def test_t1_rows_fail_when_the_positive_control_is_unproven(self):
        text = all_green().replace(f"look case=pc config=control {PROVEN}", f"look case=pc config=control {UNPROVEN}")
        rows = verdicts(text)
        self.assertEqual("fail", rows["8c"].result)
        for rid in lr.T1_ROWS:
            self.assertEqual("fail", rows[rid].result, rid)
            self.assertIn("unproven", rows[rid].reason, rid)

    def test_stuck_watched_is_judged_by_its_rows_and_needs_the_positive_control(self):
        """The looker while EgtKorin watches; a stuck file with a COMPLETE row (or none) is a red, not
        predicted; green only while 8c is proven."""
        stuck_green = STUCK
        text = all_green()
        self.assertEqual("pass", verdicts(text)["stuck-watched"].result)
        red = stuck_green.replace("stuck_complete=0", "stuck_complete=1").replace("verdict=green", "verdict=red")
        r = verdicts(text.replace(stuck_green, red))["stuck-watched"]
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("stuck_complete=1", r.reason)
        none = stuck_green.replace("stuck=40 stuck_judged=37", "stuck=3 stuck_judged=0") \
            .replace("verdict=green proven=yes", "verdict=red proven=no")
        self.assertEqual("fail", verdicts(text.replace(stuck_green, none))["stuck-watched"].result)
        unproven = text.replace(f"look case=pc config=control {PROVEN}", f"look case=pc config=control {UNPROVEN}")
        r = verdicts(unproven)["stuck-watched"]
        self.assertEqual("fail", r.result)
        self.assertIn("unproven", r.reason)

    def test_stuck_watched_is_a_row_of_the_matrix_and_a_case_of_the_script(self):
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        listed = __import__("re").search(r"^rows=\(([^)]*)\)", script, __import__("re").M).group(1).split()
        self.assertIn("stuck-watched", listed)
        self.assertIn("[stuck-watched]=", script)
        self.assertIn("look_case stuck_watched both", script)
        self.assertIn("[stuck_watched]=", script)

    def test_stuck_watched_runs_last_after_the_observers_and_the_probes(self):
        """Only the not-debuggable build's probes (which need every run-as done first) come after it, with
        their time kept."""
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        at = script.index("\nlook_case stuck_watched both")
        for before in ("\nobservers_fact\n", "\nlook_case self_look both\n", "files/realtime-matrix/rows.txt"):
            self.assertLess(script.index(before), at, before)
        self.assertLess(at, script.index("    nonutf8_probe not-debuggable"))
        # Only the not-debuggable build's non-UTF-8 case is left after it; its budget is kept.
        self.assertRegex(script, r"\nlook_case stuck_watched both \$\(\(case_s\[nonutf8\] \+ \d+\)\)\n")

    def test_media_reads_log_the_bytes_read_and_how_the_read_ended_next_to_the_sha_match(self):
        """Step 2's fact is the bytes MediaStore's descriptor served and how the read ended. Asked
        from inside an app now (the shell's read found no row for any path); the run is in test_realtime_matrix_h42."""
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        body = __import__("re").search(r"^media_reads\(\) \{.*?^\}$", script, __import__("re").M | __import__("re").S)
        self.assertIn('"sha_match=$(', body.group(0))
        test = (Path(__file__).resolve().parent.parent / "android/app/src/androidTest/kotlin/io/github/egt17baa/"
                "egtkorin/files/LookOracleTest.kt").read_text(encoding="utf-8")
        self.assertIn('"rt8 look media_read path=$relative ${mediaRead(', test)
        for key in ("query_rows=", "media_size=", "bytes=", "sha=", "error="):
            self.assertIn(key, test)

    def test_the_positive_control_needs_egtkorin_stopped(self):
        text = all_green().replace("rt8 look pc app_running=no", "rt8 look pc app_running=yes")
        self.assertEqual("fail", verdicts(text)["8c"].result)

    def test_t0_needs_egtkorin_stopped_and_no_difference(self):
        self.assertEqual("fail", verdicts(all_green().replace("t0 app_running=no", "t0 app_running=yes"))["t0"].result)
        red = all_green().replace(f"look case=t0 config=control {GREEN}", f"look case=t0 config=control {RED}")
        self.assertEqual("fail", verdicts(red)["t0"].result)

    def test_isdir_fails_on_a_junit_failure_or_no_line(self):
        self.assertEqual("fail", verdicts(all_green() + "look case=isdir config=none junit=failed\n")["isdir"].result)
        self.assertEqual("fail", verdicts(all_green().replace("rt8 look isdir sdk", "x"))["isdir"].result)


class MovedFileTest(unittest.TestCase):
    """T3 and T-evade write EICAR: EgtKorin moves it into the quarantine, so the oracle finds no file. That passes only
    when the case's own line says the file is held (`held=yes`); a folder found empty otherwise is a fail."""

    GONE = "files=0 stuck=0 row_diff=0 missing=0 stuck_modify=0 stuck_no_modify=0 stuck_no_events=0 verdict=red"

    def gone(self, case, extra):
        return all_green().replace(f"look case={case} config=both {GREEN}", f"look case={case} config=both {self.GONE}") \
            + extra

    def test_t3_moved_and_held_passes(self):
        text = self.gone("never_closed", "").replace("row=COMPLETE/68/true", "row=null/null/false held=yes")
        self.assertEqual("pass", verdicts(text)["t3"].result)

    def test_t3_gone_but_not_held_fails(self):
        text = self.gone("never_closed", "").replace("row=COMPLETE/68/true", "row=null/null/false held=no")
        self.assertEqual("fail", verdicts(text)["t3"].result)

    def test_self_look_moved_and_held_passes(self):
        text = self.gone("self_look", "rt8 look self_look row=null/null/null/null held=yes media_uri=null\n")
        self.assertEqual("pass", verdicts(text)["self-look"].result)

    def test_self_look_gone_but_not_held_fails(self):
        text = self.gone("self_look", "rt8 look self_look row=null/null/null/null held=no media_uri=null\n")
        self.assertEqual("fail", verdicts(text)["self-look"].result)

    def test_self_look_untested_until_a_file_is_stuck_by_its_own_look(self):
        """T-evade is tested only on a file its own writer's look left stuck (its stat after
        the close reads 0); none in the tries, or no tries line, is no test of it."""
        tried = "rt8 look self_look tries=37 stuck=yes stat_size=0 file=Download/x/self-look-36.com"
        none = "rt8 look self_look tries=2000 stuck=no stat_size=68 file=Download/x/self-look-1999.com"
        r = verdicts(all_green().replace(tried, none))["self-look"]
        self.assertEqual("fail", r.result)
        self.assertIn("T-evade untested", r.reason)
        self.assertIn("tries=2000", r.reason)
        self.assertEqual("fail", verdicts(all_green().replace(tried + "\n", ""))["self-look"].result)
        self.assertEqual("pass", verdicts(all_green())["self-look"].result)

    def test_a_burst_folder_found_empty_never_passes(self):
        text = self.gone("burst", "rt8 look self_look held=yes\nrt8 look t3 held=yes\n")
        self.assertEqual("fail", verdicts(text)["8o"].result)

    def test_self_look_fails_when_another_process_reads_eicar_that_egtkorin_did_not_hold(self):
        text = all_green() + "rt8 look self_look shell_read_sha=x shell_read_eicar=yes\n" \
            + "rt8 look self_look row=COMPLETE/0/false/- held=no media_uri=content://m/1\n"
        self.assertEqual("fail", verdicts(text)["self-look"].result)


class WritersTest(unittest.TestCase):
    """Review I-4: T1 and T2 by MediaStore's stream and by DownloadManager, judged by the oracle like the direct
    writer; the bursts by those writers are T1 too (they count only with the positive control proven)."""

    def test_the_media_store_and_download_manager_cases_are_rows(self):
        self.assertEqual(("burst_media", "both"), lr.ORACLE_CASES["8o-media"])
        self.assertEqual(("burst_download", "both"), lr.ORACLE_CASES["8o-download"])
        self.assertEqual(("writers_media", "both"), lr.ORACLE_CASES["t2-media"])
        self.assertEqual(("writers_download", "both"), lr.ORACLE_CASES["t2-download"])
        self.assertIn("8o-media", lr.T1_ROWS)
        self.assertIn("8o-download", lr.T1_ROWS)

    def test_the_measurement_cases_are_judged_too(self):
        self.assertEqual(("fuse_mtime", "both"), lr.ORACLE_CASES["mtime-writes"])
        self.assertEqual(("modify", "both"), lr.ORACLE_CASES["modify"])


class PendingTest(unittest.TestCase):
    """Re-review m-C: a MediaStore writer that uses IS_PENDING, as apps normally write through
    MediaStore (the file is `.pending-…` until published, then renamed), judged by the oracle like the others: a T1
    row of its own."""

    def test_the_is_pending_burst_is_an_oracle_row_of_t1(self):
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(("burst_pending", "both"), lr.ORACLE_CASES["8o-pending"])
        self.assertIn("8o-pending", lr.T1_ROWS)
        script = (root / "scripts" / "realtime_matrix.sh").read_text(encoding="utf-8")
        self.assertIn("[burst_pending]=", script)
        self.assertRegex(script, r"for c in [^;]*\bburst_pending\b[^;]*; do look_case \"\$c\" both; done")
        test = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt"
                ).read_text(encoding="utf-8")
        self.assertIn("fun burst_pending()", test)
        self.assertIn('putBoolean("pending", true)', test)
        writer = (root / "android/e2e-writer/src/io/github/egt17baa/e2ewriter/WriterProvider.java").read_text(
            encoding="utf-8")
        self.assertIn('in.getBoolean("pending")', writer)

    def test_a_red_pending_burst_fails_its_row(self):
        text = all_green().replace(f"look case=burst_pending config=both {GREEN}",
                                   f"look case=burst_pending config=both {RED}")
        self.assertEqual("fail", verdicts(text)["8o-pending"].result)


class PredictedTest(unittest.TestCase):
    """Each red is marked predicted or not; predicted are t2, t2-media and t2-download at X
    and X+100 ms (every differing file one of those pauses), and self-look. Nothing is demoted: a predicted red is
    still a fail."""

    def red(self, case, diffs):
        line = f"look case={case} config=both {RED} diff_all={','.join(diffs)}"
        return all_green().replace(f"look case={case} config=both {GREEN}", line)

    def test_t2_red_only_at_x_and_x_plus_100_is_predicted_and_still_fails(self):
        for rid, case, names in (
            ("t2", "writers", ["d/p3000-0.txt", "d/p3100-4.txt", "d/e3100-1.txt", "d/two-3000.txt", "d/two-3100.txt"]),
            ("t2-media", "writers_media", ["d/mo3000-0.txt", "d/me3100-2.txt"]),
            ("t2-download", "writers_download", ["d/p3100-1.txt"]),
        ):
            r = verdicts(self.red(case, names))[rid]
            self.assertEqual("fail", r.result, rid)
            self.assertEqual("predicted", r.red, rid)
            self.assertIn("red=predicted", r.line())

    def test_t2_red_at_another_pause_is_not_predicted(self):
        for names in (["d/p3000-0.txt", "d/p2900-0.txt"], ["d/e100-0.txt"], ["d/two-2900.txt"], ["d/p0-1.txt"]):
            r = verdicts(self.red("writers", names))["t2"]
            self.assertEqual("not_predicted", r.red, names)

    def test_t2_red_with_its_list_too_long_or_absent_is_not_predicted(self):
        self.assertEqual("not_predicted", verdicts(self.red("writers", ["over"]))["t2"].red)
        text = all_green().replace(f"look case=writers config=both {GREEN}", f"look case=writers config=both {RED}")
        self.assertEqual("not_predicted", verdicts(text)["t2"].red)

    def test_a_junit_failure_or_a_case_not_run_is_not_predicted(self):
        text = self.red("writers", ["d/p3000-0.txt"]) + "look case=writers config=both junit=failed\n"
        self.assertEqual("not_predicted", verdicts(text)["t2"].red)
        text = all_green().replace(f"look case=self_look config=both {GREEN}",
                                   "look case=self_look config=both verdict=not_run reason=budget")
        self.assertEqual("not_predicted", verdicts(text)["self-look"].red)

    def test_a_self_look_red_is_predicted(self):
        r = verdicts(self.red("self_look", ["d/self-look.com"]))["self-look"]
        self.assertEqual(("fail", "predicted"), (r.result, r.red))

    def test_any_other_red_is_not_predicted_and_a_pass_has_no_mark(self):
        rows = verdicts(self.red("burst", ["d/f-00001.txt"]))
        self.assertEqual("not_predicted", rows["8o"].red)
        self.assertEqual("", rows["t0"].red)
        self.assertIn("red=- ", rows["t0"].line())

    def test_the_predicted_pauses_are_x_and_x_plus_100_of_lookgate(self):
        import re
        root = Path(__file__).resolve().parent.parent
        gate = (root / "android/app/src/main/kotlin/io/github/egt17baa/egtkorin/files/LookGate.kt").read_text("utf-8")
        x = int(re.search(r"const val X_MS = ([0-9_]+)L", gate).group(1).replace("_", ""))
        self.assertEqual((x, x + 100), lr.PREDICTED_PAUSES_MS)

    def test_the_table_marks_each_red_and_names_the_unpredicted(self):
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        self.assertIn("predicted", script)
        self.assertIn("not predicted", script)
        self.assertIn("unpredicted", script)


class TableRunTest(unittest.TestCase):
    """The table part of realtime_matrix.sh, run by bash on made-up rows: a row with no line at all is written «not
    run», every red is marked, and the ones not predicted are named. Before, a row with no line ended the script
    under `set -e -o pipefail` before any table was written."""

    def test_the_table_is_written_with_every_red_marked(self):
        import subprocess
        import tempfile
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        table_part = script[script.index("\nrows=(1 2 3") + 1:]
        text = all_green().replace(f"look case=writers config=both {GREEN}",
                                   f"look case=writers config=both {RED} diff_all=d/p3000-1.txt")
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows.txt").write_text("\n".join(r.line() for r in lr.judge(text)) + "\n", encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; rows_file='{d}/rows.txt'; junit_file='{d}/j.txt'; sdk=99; release=x\n"
            (Path(d) / "j.txt").write_text("", encoding="utf-8")
            done = subprocess.run(["bash", "-c", head + table_part], capture_output=True, text=True, check=False)
        self.assertEqual(1, done.returncode, done.stderr)
        rows = {ln.split("|")[1].strip(): ln for ln in done.stdout.splitlines() if ln.startswith("| ")}
        self.assertIn("| not run | not predicted |", rows["1"])
        self.assertIn("predicted", rows["t2"])
        self.assertIn("| pass |  |", rows["t0"])
        self.assertIn("Reds not predicted (for review by name): 1 ", done.stdout)


class ObserverFactTest(unittest.TestCase):
    """A fact: two FileObservers on one folder in EgtKorin's process, the second stopped;
    does the first still hear a write? Same folder by one path, then by two. «Does not hear» is a fact for review
    (`result=fact`, `red=fact`), not a red; a case not run, a JUnit failure or a control that heard nothing is."""

    def test_the_first_still_hearing_passes(self):
        rows = verdicts(all_green())
        self.assertEqual("pass", rows["observers"].result)
        self.assertEqual("pass", rows["observers-paths"].result)

    def test_the_first_not_hearing_is_a_fact_not_a_red(self):
        text = all_green().replace(OBSERVERS.format(p="two", h="yes"), OBSERVERS.format(p="two", h="no"))
        r = verdicts(text)["observers-paths"]
        self.assertEqual("fact", r.result)
        self.assertEqual("fact", r.red)
        self.assertIn("does not hear", r.reason)
        self.assertRegex(r.line(), r"row=observers-paths result=fact .*triggers=both red=fact reason=")
        self.assertEqual("pass", verdicts(text)["observers"].result)

    def test_a_control_that_heard_nothing_fails_unpredicted(self):
        for broken in ("alone=yes", "fresh=yes"):
            line = OBSERVERS.format(p="one", h="no").replace(broken, broken.replace("yes", "no"))
            r = verdicts(all_green().replace(OBSERVERS.format(p="one", h="yes"), line))["observers"]
            self.assertEqual(("fail", "not_predicted"), (r.result, r.red), broken)
            self.assertIn("control", r.reason)

    def test_an_after_stop_value_neither_yes_nor_no_fails_unpredicted(self):
        """Re-review 2 of look, m-3: a missing or garbled `after_stop_first` is no fact (Q7)."""
        good = OBSERVERS.format(p="one", h="yes")
        for broken in (good.replace("after_stop_first=yes", "after_stop_first=maybe"),
                       good.replace(" after_stop_first=yes", ""),
                       good.replace("after_stop_first=yes", "after_stop_first=")):
            r = verdicts(all_green().replace(good, broken))["observers"]
            self.assertEqual(("fail", "not_predicted"), (r.result, r.red), broken)
            self.assertIn("after_stop_first", r.reason)

    def test_not_run_or_junit_failed_fails_unpredicted(self):
        gone = all_green().replace(OBSERVERS.format(p="one", h="yes") + "\n", "")
        self.assertEqual(("fail", "not_predicted"), (verdicts(gone)["observers"].result, verdicts(gone)["observers"].red))
        self.assertIn("not run", verdicts(gone)["observers"].reason)
        budget = gone + "look observers verdict=not_run reason=budget\n"
        self.assertIn("budget", verdicts(budget)["observers"].reason)
        junit = all_green() + "look observers junit=failed\n"
        self.assertEqual("fail", verdicts(junit)["observers"].result)
        self.assertEqual("fail", verdicts(junit)["observers-paths"].result)

    def test_the_table_marks_a_fact_and_it_does_not_turn_the_column_red(self):
        import subprocess
        import tempfile
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        table_part = script[script.index("\nrows=(1 2 3") + 1:]
        listed = __import__("re").search(r"^rows=\(([^)]*)\)", script, __import__("re").M).group(1).split()
        text = all_green().replace(OBSERVERS.format(p="two", h="yes"), OBSERVERS.format(p="two", h="no"))
        lines = [r.line() for r in lr.judge(text)]
        # Every other row passes (the matrix's own rows too), so only the fact is left to judge.
        lines += [f"RealtimeMatrixTest row={n} result=pass ms=1 bound=2 triggers=both" for n in listed
                  if n not in lr.ROW_IDS]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; rows_file='{d}/rows.txt'; junit_file='{d}/j.txt'; sdk=99; release=x\n"
            (Path(d) / "j.txt").write_text("", encoding="utf-8")
            done = subprocess.run(["bash", "-c", head + table_part], capture_output=True, text=True, check=False)
        rows = {ln.split("|")[1].strip(): ln for ln in done.stdout.splitlines() if ln.startswith("| ")}
        self.assertIn("| fact |", rows["observers-paths"])
        self.assertIn("Facts for review: observers-paths", done.stdout)
        self.assertNotIn("Reds not predicted", done.stdout)
        self.assertIn("Column green", done.stdout)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)

    def test_the_script_runs_the_fact_case_with_its_budget(self):
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        self.assertIn("[observers]=", script)
        self.assertIn("SharedObserverFactTest", script)
        self.assertIn('left_s "${case_s[observers]}"', script)


class NonUtf8Test(unittest.TestCase):
    ND = NONUTF8.format(b="not-debuggable", a="411", j="0")

    def _nd(self, text):
        return verdicts(text)["nonutf8-nd"]

    def test_a_new_pid_or_a_jni_error_fails_the_probe(self):
        for bad in (self.ND.replace("pid_after=411", "pid_after=977"), self.ND.replace("jni_errors=0", "jni_errors=2"),
                    self.ND.replace("pid_after=411", "pid_after=none"), self.ND.replace("junit=ok", "junit=failed")):
            self.assertEqual("fail", self._nd(all_green().replace(self.ND, bad)).result, bad)

    def test_a_missing_build_fails_as_not_run(self):
        text = all_green().replace(self.ND, "look nonutf8 build=not-debuggable verdict=not_run reason=no_apk")
        r = self._nd(text)
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)

    def test_the_debug_build_and_the_nio_probe_left_the_matrix(self):
        """The debug build's CheckJNI abort is the platform's; the NIO lead failed."""
        self.assertNotIn("nonutf8-debug", lr.ROW_IDS)
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        for gone in ("nonutf8_probe debug", "nio_probe", "nonutf8-debug", "nio_names"):
            self.assertNotIn(gone, script)
        test = (Path(__file__).resolve().parent.parent / "android/app/src/androidTest/kotlin/io/github/egt17baa/"
                "egtkorin/files/LookOracleTest.kt").read_text(encoding="utf-8")
        self.assertNotIn("nio_names", test)

    def test_the_name_is_unread_and_never_real_time_while_it_exists(self):
        """On 14/15 (the shell wrote the name): the watch counts it unread (>= 1); «Tiempo real» never shown in the
        watch, after a manual full pass (which reads it, so it is complete) and with a clean twin; and the claim was shown before (else not judged)."""
        self.assertEqual("pass", self._nd(all_green()).result)
        for field, bad in (("shown_watch=no", "shown_watch=yes"), ("shown_full=no", "shown_full=yes"),
                           ("shown_twin=no", "shown_twin=yes"), ("full_completed=yes", "full_completed=no"),
                           ("twin=written", "twin=failed"), ("shown_before=yes", "shown_before=no")):
            r = self._nd(all_green().replace(JUDGED, JUDGED.replace(field, bad)))
            self.assertEqual("fail", r.result, bad)
            self.assertIn(bad.split("=")[0], r.reason)
        r = self._nd(all_green().replace(self.ND, self.ND.replace("unread=4", "unread=0")))
        self.assertEqual(("fail", "unread=0"), (r.result, r.reason))
        self.assertEqual("fail", self._nd(all_green().replace(JUDGED, "")).result)

    def test_the_file_is_read_by_the_bytes_of_its_name(self):
        """Its row: whole, with the hash of what was written, no match, and never moved."""
        for field, bad in (("bytes_row=COMPLETE/NO_MATCH", "bytes_row=none"),
                           ("bytes_row=COMPLETE/NO_MATCH", "bytes_row=FAILED/UNSCANNED"),
                           ("bytes_sha=yes", "bytes_sha=no"), ("bytes_held=no", "bytes_held=yes"),
                           ("bytes_open=yes", "bytes_open=not_listed")):
            r = self._nd(all_green().replace(JUDGED, JUDGED.replace(field, bad)))
            self.assertEqual("fail", r.result, bad)
            self.assertIn(bad, r.reason)
        r = self._nd(all_green().replace(JUDGED, JUDGED[:JUDGED.index("bytes_open=")]))
        self.assertEqual("fail", r.result)
        self.assertIn("bytes_open=None", r.reason)

    def test_a_good_result_of_a_file_that_did_not_open_is_named(self):
        closed = JUDGED.replace("bytes_open=yes", "bytes_open=no")
        r = self._nd(all_green().replace(JUDGED, closed))
        self.assertEqual("fail", r.result)
        for said in ("bytes_open=no", "full_completed=yes", "bytes_row=COMPLETE/NO_MATCH"):
            self.assertIn(said, r.reason)
        honest = closed.replace("COMPLETE/NO_MATCH", "FAILED/UNSCANNED")
        honest = honest.replace("full_completed=yes", "full_completed=no")
        self.assertEqual("bytes_open=no", self._nd(all_green().replace(JUDGED, honest)).reason)

    def test_the_twin_is_judged_first_after_and_deleted_from_the_moments_the_director_set(self):
        """The twin: never «Tiempo real» while the unreadable file exists, with a twin that was there first
        (judged from the file's write on, after the 2X grace; the claim shown before, else not judged), with a twin
        made after (from its creation on) and with the twin deleted while the file exists."""
        self.assertEqual("pass", self._nd(all_green()).result)
        for field, bad in (("shown_twin_first=no", "shown_twin_first=yes"),
                           ("shown_twin_after=no", "shown_twin_after=yes"),
                           ("shown_twin_deleted=no", "shown_twin_deleted=yes"),
                           ("twin_first=written", "twin_first=move_failed"),
                           ("twin_first=written", "twin_first=no_row"),
                           ("shown_before_first=yes", "shown_before_first=no"),
                           ("twin_deleted=yes", "twin_deleted=no"),
                           ("left_after_delete=1", "left_after_delete=0")):
            r = self._nd(all_green().replace(JUDGED, JUDGED.replace(field, bad)))
            self.assertEqual("fail", r.result, bad)
            self.assertIn(bad.split("=")[0], r.reason)
        # A run of the older test (none of the new fields) is not judged green.
        older = ("build=not-debuggable rt8 look nonutf8 shell=written listed_utf16=0078002ddbbadfb400780074 "
                 "alive=yes shown_before=yes grace_ms=6000 shown_watch=no full_completed=no shown_full=no "
                 "twin=written shown_twin=no pid_end=411")
        r = self._nd(all_green().replace(JUDGED, older))
        self.assertEqual("fail", r.result)
        for key in ("shown_twin_first", "shown_twin_after", "shown_twin_deleted"):
            self.assertIn(key, r.reason)

    def test_the_twin_first_grace_is_4x_and_an_older_grace_is_not_judged_green(self):
        """Rule (b) acts at the close + the debounce's two quiet times + the queue, so the twin-first phase
        judges from 4X (12 s) after the write, not 2X. A line with a shorter grace, or none, is red."""
        import re
        root = Path(__file__).resolve().parent.parent
        test = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt") \
            .read_text(encoding="utf-8")
        self.assertRegex(test, r"const val NONUTF8_TWIN_FIRST_GRACE_MS = LookGate\.X_MS \* 4\n")
        first = test[test.index("    private fun twinFirst("):]
        first = first[:first.index("\n    }\n")]
        steps = [first.index(step) for step in (
            "val said = writeNonUtf8(tw)", "SystemClock.sleep(NONUTF8_TWIN_FIRST_GRACE_MS)",
            "shown.since()\n            SystemClock.sleep(NONUTF8_JUDGE_MS)", "val twinFirst = shown.since()")]
        self.assertEqual(sorted(steps), steps)
        self.assertNotIn("SystemClock.sleep(NONUTF8_GRACE_MS)", first)
        self.assertIn("grace_first_ms=$NONUTF8_TWIN_FIRST_GRACE_MS", test)
        x_ms = int(re.search(r"const val X_MS = ([0-9_]+)L?", (root / "android/app/src/main/kotlin/io/github/egt17baa/"
                                                                "egtkorin/files/LookGate.kt").read_text(encoding="utf-8"))
                   .group(1).replace("_", ""))
        self.assertIn(f"grace_first_ms={4 * x_ms} ", JUDGED)
        for bad in (JUDGED.replace("grace_first_ms=12000", "grace_first_ms=6000"),
                    JUDGED.replace("grace_first_ms=12000 ", "")):
            r = self._nd(all_green().replace(JUDGED, bad))
            self.assertEqual("fail", r.result, bad)
            self.assertIn("grace_first_ms", r.reason)

    def test_twin_first_is_green_only_when_a_rule_saw_the_twin_before_any_listing(self):
        """Green needs the rule's own line for the twin's folder (`rt8 scan arrival-of-stored-file` or
        `rt8 arrival unexplained`), first. A listing that got there first, or no line at all, is the row's own value
        and red: it comes for review and is not a product failure by itself."""
        for by in ("listing", "none"):
            r = self._nd(all_green().replace(self.ND, self.ND.replace("twin_first_by=rule", f"twin_first_by={by}")))
            self.assertEqual("fail", r.result, by)
            self.assertIn(f"twin_first_by={by}", r.reason)
        r = self._nd(all_green().replace(self.ND, self.ND.replace("twin_first_by=rule ", "")))
        self.assertEqual("fail", r.result)
        self.assertIn("twin_first_by=None", r.reason)

    def test_the_twin_first_phase_runs_with_the_mediastore_trigger_off(self):
        """So that a listing cannot get there first, the phase runs with the FileObserver trigger only; the
        watch has both again for the phases after it."""
        test = (Path(__file__).resolve().parent.parent / "android/app/src/androidTest/kotlin/io/github/egt17baa/"
                "egtkorin/files/LookOracleTest.kt").read_text(encoding="utf-8")
        body = test[test.index("    fun nonutf8() ="):test.index("    private fun twinAfter(")]
        order = [body.index(step) for step in (
            'startWatch("file-observer")', "val first = twinFirst(dir, state, shown)", "startWatch(TRIGGERS_BOTH)",
            "val before = claimShown(state)", "val said = writeNonUtf8(dir)")]
        self.assertEqual(sorted(order), order)
        # Minor m-C: the line says the configuration armed when the unreadable file is written (the hook
        # files' state), not a literal; the row requires it.
        self.assertNotIn("first_triggers=file-observer", body)
        self.assertIn("first_triggers=${first.triggers} ", body)
        first = test[test.index("    private fun twinFirst("):]
        first = first[:first.index("\n    }\n")]
        self.assertLess(first.index("val armed = armedTriggers()"), first.index("val said = writeNonUtf8(tw)"))
        armed = test[test.index("    private fun armedTriggers()"):]
        self.assertIn("hookFile(", armed[:armed.index("\n    }\n")])

    def test_twin_first_is_green_only_with_the_file_observer_trigger_alone_armed(self):
        """Minor m-C: `first_triggers` is what the test found armed; with the twin written, anything but
        `file-observer` (a MediaStore recovery could list first), or no field, is red."""
        for bad in ("both", "media-store", "walks", ""):
            r = self._nd(all_green().replace(JUDGED, JUDGED.replace("first_triggers=file-observer",
                                                                    f"first_triggers={bad}")))
            self.assertEqual("fail", r.result, bad)
            self.assertIn("first_triggers", r.reason)
        r = self._nd(all_green().replace(JUDGED, JUDGED.replace("first_triggers=file-observer ", "")))
        self.assertEqual("fail", r.result)
        self.assertIn("first_triggers=None", r.reason)

    def test_the_test_judges_the_twin_from_the_moments_the_director_set(self):
        """Read in the instrumented test: the twin-first window opens at the unreadable file's write (the
        grace discarded), the twin-after window at the twin's creation and the deleted window at its deletion, with no
        15-minute check asked for before any of them is read."""
        test = (Path(__file__).resolve().parent.parent / "android/app/src/androidTest/kotlin/io/github/egt17baa/"
                "egtkorin/files/LookOracleTest.kt").read_text(encoding="utf-8")
        body = test[test.index("    fun nonutf8() ="):test.index("    /** Whether «Tiempo real» ([RealtimeMatrixTest.Claim])")]
        for key in ("shown_twin_first=", "shown_twin_after=", "shown_twin_deleted=", "shown_before_first=",
                    "twin_first=", "twin_deleted=", "left_after_delete="):
            self.assertIn(key, body, key)
        self.assertEqual(1, body.count("graph.periodicFileCheck()"))
        order = [body.index(step) for step in (
            "val first = twinFirst(dir, state, shown)",      # the twin there first, before any unreadable file
            "val said = writeNonUtf8(dir)",
            "twinAfter(dir, listed, shown)",
            'File(dir, m).writeText("clean\\n")',             # the twin made after
            "val twinAfter = shown.since()",                 # read before any 15-minute check
            "graph.periodicFileCheck()",
            "File(dir, mangled).delete()",                   # the twin deleted while the file exists
            "val twinDeleted = shown.since()",
            "graph.fullScan.run(FullScanKind.MANUAL)",
        )]
        self.assertEqual(sorted(order), order)
        # Twin first: the claim is waited for, the file written, the grace discarded, then the window read.
        first = body[body.index("    private fun twinFirst("):]
        self.assertLess(body.index("val full = runBlocking"), body.index("    private fun twinFirst("))
        steps = [first.index(step) for step in (
            "val before = claimShown(state)", "val said = writeNonUtf8(tw)",
            "SystemClock.sleep(NONUTF8_TWIN_FIRST_GRACE_MS)",
            "shown.since()\n            SystemClock.sleep(NONUTF8_JUDGE_MS)", "val twinFirst = shown.since()")]
        self.assertEqual(sorted(steps), steps)
        self.assertNotIn("periodicFileCheck", first)
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        self.assertIn("rt8 (ev|arrival|scan arrival-of-stored-file|deb gone|host recovery|rs unread|watch offer)",
                      script)

    def test_where_the_shell_cannot_write_the_name_there_is_nothing_to_judge(self):
        """36 and later: the mount refuses the name (`shell=-`). Nothing to judge is not a
        pass; the row reads «not judged» (`result=not_judged red=not_judged`), never green, never red."""
        refused = ("build=not-debuggable rt8 look nonutf8 shell=- listed_utf16= alive=yes shown_before=yes "
                   "grace_ms=6000 shown_watch=no full_completed=- shown_full=no twin=- shown_twin=no pid_end=411")
        text = all_green().replace(JUDGED, refused).replace(self.ND, self.ND.replace("unread=4", "unread=0"))
        r = self._nd(text)
        self.assertEqual(lr.NOT_JUDGED, r.result)
        self.assertEqual(lr.NOT_JUDGED, r.red)
        self.assertIn("could not write", r.reason)


class JudgedByRowTest(unittest.TestCase):
    """An EICAR case's folder-oracle summary line (its file quarantined, so `files=0
    verdict=red` by design) names the row that judges it, `judged_by=row:<id>`; the judge is the `row=` table."""

    def test_every_eicar_case_names_its_row_and_no_other_case_does(self):
        import look_oracle as lo
        want = {lr.ORACLE_CASES[rid][0]: rid for rid in lr.MOVED_CASES}
        self.assertEqual(want, lo.JUDGED_BY_ROW)
        empty = lo.compare({}, {}, {}, {}, want_rows=True)
        for case, rid in want.items():
            line = lo.line(case, "both", empty)
            self.assertIn("verdict=red", line)
            self.assertIn(f"judged_by=row:{rid}", line)
        for case in ("writers", "pc", "t0"):
            self.assertNotIn("judged_by=", lo.line(case, "both", empty))

    def test_the_rows_read_the_same_with_the_field(self):
        text = all_green()
        marked = text
        for case, rid in ((lr.ORACLE_CASES[r][0], r) for r in lr.MOVED_CASES):
            marked = re.sub(rf"^(look case={case} config=both .*)$", rf"\1 judged_by=row:{rid}", marked,
                            flags=re.MULTILINE)
        self.assertNotEqual(text, marked)
        self.assertEqual(verdicts(text), verdicts(marked))


class PremiseTest(unittest.TestCase):
    """A close whose look read bytes with no MODIFY and no gap, per way of writing, is red."""

    def test_each_way_of_writing_has_its_row_from_its_case(self):
        self.assertEqual({"premise-direct": "writers", "premise-media": "writers_media",
                          "premise-pending": "burst_pending", "premise-download": "writers_download"},
                         lr.PREMISE_ROWS)

    def test_one_broken_close_fails_its_row_not_predicted(self):
        for rid, case in lr.PREMISE_ROWS.items():
            text = all_green().replace(f"rt8 look premise case={case} broken=0",
                                       f"rt8 look premise case={case} broken=1")
            r = verdicts(text)[rid]
            self.assertEqual("fail", r.result, rid)
            self.assertEqual("not_predicted", r.red, rid)
            self.assertIn("premise broken", r.reason)
            others = {k for k, v in verdicts(text).items() if v.result != "pass"}
            self.assertEqual({rid}, others)

    def test_a_missing_premise_line_is_not_run(self):
        for rid, case in lr.PREMISE_ROWS.items():
            text = all_green().replace(f"rt8 look premise case={case} broken=0\n", "")
            r = verdicts(text)[rid]
            self.assertEqual("fail", r.result, rid)
            self.assertIn("not run", r.reason)

    def test_the_script_names_every_premise_row(self):
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        for rid in lr.PREMISE_ROWS:
            self.assertIn(f"[{rid}]=", script)
            self.assertIn(f" {rid}", script)


class DropperTest(unittest.TestCase):
    """Each dropper row passes only on its own outcome line within its bound."""

    def test_no_outcome_line_fails(self):
        text = "\n".join(ln for ln in all_green().splitlines() if not ln.startswith("rt8 look dropper_late "))
        self.assertEqual("fail", verdicts(text)["dropper-late"].result)

    def test_no_outcome_within_the_bound_fails(self):
        text = all_green().replace("rt8 look dropper_append outcome_ms=4200", "rt8 look dropper_append outcome_ms=-1")
        self.assertEqual("fail", verdicts(text)["dropper-append"].result)

    def test_neither_held_nor_detected_and_alerted_fails(self):
        line = ("rt8 look dropper_late outcome_ms=4200 bound_ms=13000 x_ms=3000 row=COMPLETE/68/true "
                "verdict=KNOWN_MALWARE alert=yes held=yes")
        text = all_green().replace(line, line.replace("alert=yes held=yes", "alert=no held=no"))
        self.assertEqual("fail", verdicts(text)["dropper-late"].result)

    def test_detected_and_alerted_not_held_passes(self):
        line = ("rt8 look dropper_late outcome_ms=4200 bound_ms=13000 x_ms=3000 row=COMPLETE/68/true "
                "verdict=KNOWN_MALWARE alert=yes held=yes")
        text = all_green().replace(line, line.replace("held=yes", "held=no"))
        self.assertEqual("pass", verdicts(text)["dropper-late"].result)


class HeldEmptyTest(unittest.TestCase):
    """A file held open and empty for 4 s in a folder older than X, then written. Its
    row passes only when the trace shows no look at it before its first MODIFY, and its outcome is a dropper's."""

    def test_a_look_before_the_first_modify_fails(self):
        text = all_green().replace(HELD_EMPTY, HELD_EMPTY.replace("looks_before_modify=0", "looks_before_modify=1"))
        r = verdicts(text)["held-empty"]
        self.assertEqual("fail", r.result)
        self.assertIn("looked at 1 time(s) before its first MODIFY", r.reason)

    def test_no_modify_heard_fails(self):
        text = all_green().replace(HELD_EMPTY, HELD_EMPTY.replace("modify_seen=yes", "modify_seen=no"))
        r = verdicts(text)["held-empty"]
        self.assertEqual("fail", r.result)
        self.assertIn("no MODIFY heard", r.reason)

    def test_no_judge_line_fails_as_not_run(self):
        text = all_green().replace(HELD_EMPTY + "\n", "")
        r = verdicts(text)["held-empty"]
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)

    def test_its_outcome_is_a_droppers(self):
        line = ("rt8 look held_empty outcome_ms=4200 bound_ms=13000 x_ms=3000 row=COMPLETE/68/true "
                "verdict=KNOWN_MALWARE alert=yes held=yes")
        text = all_green().replace(line, line.replace("outcome_ms=4200", "outcome_ms=-1").replace(
            "alert=yes held=yes", "alert=no held=no"))
        self.assertEqual("fail", verdicts(text)["held-empty"].result)

    def _script(self, trace):
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            t = Path(d) / "trace.txt"
            t.write_text(trace, encoding="utf-8")
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                       FAKE_LOOK_TRACE=str(t), JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())))
            env.pop("GITHUB_STEP_SUMMARY", None)
            subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"],
                           env=env, capture_output=True, text=True, timeout=120, check=False)
            return (Path(d) / "out" / "look.txt").read_text(encoding="utf-8")

    P = "/storage/emulated/0/Download/egtkorin-look-held_empty-9/held.com"
    HEAD = ("12-18 14:22:00.000   411   430 I EgtKorinE2E: rt8 look case=held_empty config=both "
            "dir=Download/egtkorin-look-held_empty-9\n"
            f"12-18 14:22:05.000   411   430 I EgtKorinE2E: rt8 look held_empty path={P} held_ms=4000\n"
            f"12-18 14:22:05.001   411   432 I EgtKorinE2E: rt8 ev mask=100 dir=false path={P}\n"
            f"12-18 14:22:05.002   411   432 I EgtKorinE2E: rt8 ev mask=20 dir=false path={P}\n")

    def _line(self, look):
        return next(ln for ln in look.splitlines() if ln.startswith("rt8 look held_empty looks_before_modify="))

    def test_the_script_counts_the_scans_of_the_held_file_before_its_first_modify(self):
        look = self._script(
            self.HEAD
            + f"12-18 14:22:07.000   411   433 I EgtKorinE2E: rt8 scan unopened path={self.P}\n"
            + f"12-18 14:22:07.100   411   433 I EgtKorinE2E: rt8 scan unopened path={self.P}.other\n"
            + f"12-18 14:22:09.005   411   432 I EgtKorinE2E: rt8 ev mask=2 dir=false path={self.P}\n"
            + f"12-18 14:22:12.100   411   433 I EgtKorinE2E: rt8 scan readStart=1 bytes=68 path={self.P}\n")
        self.assertEqual("rt8 look held_empty looks_before_modify=1 modify_seen=yes create_heard=yes",
                         self._line(look))

    def test_every_kind_of_lookup_by_path_before_the_first_modify_is_counted(self):
        """Review I-2: the harm is any lookup by path between create and first write, not only a
        scan: dropper_late's empty look was a recovery's `lstat`. One line of each kind is one look."""
        kinds = ("rt8 lookup stat", "rt8 lookup lstat", "rt8 lookup entry", "rt8 lookup type", "rt8 lookup deb",
                 "rt8 lookup open", "rt8 lookup follow", "rt8 lookup attributes",
                 "rt8 rs row run=2 same=true stat=s=0 row=s=0 m=1 c=1 i=7 skippable=true status=COMPLETE",
                 "rt8 rs norow run=2 stat=s=0", "rt8 rs nostat run=2", "rt8 scan unopened")
        for kind in kinds:
            look = self._script(
                self.HEAD
                + f"12-18 14:22:07.000   411   433 I EgtKorinE2E: {kind} path={self.P}\n"
                + f"12-18 14:22:07.100   411   433 I EgtKorinE2E: {kind} path={self.P}.other\n"
                + f"12-18 14:22:09.005   411   432 I EgtKorinE2E: rt8 ev mask=2 dir=false path={self.P}\n"
                + f"12-18 14:22:12.100   411   433 I EgtKorinE2E: {kind} path={self.P}\n")
            self.assertEqual("rt8 look held_empty looks_before_modify=1 modify_seen=yes create_heard=yes",
                             self._line(look), kind)

    def test_a_create_that_was_not_heard_fails_the_row(self):
        """Without the CREATE heard the gate was never tested, whatever the count says."""
        text = all_green().replace(HELD_EMPTY, HELD_EMPTY.replace("create_heard=yes", "create_heard=no"))
        r = verdicts(text)["held-empty"]
        self.assertEqual("fail", r.result)
        self.assertIn("create_heard=no", r.reason)

    def test_the_script_says_a_create_not_heard(self):
        look = self._script(
            self.HEAD.replace(f"rt8 ev mask=100 dir=false path={self.P}\n", f"rt8 ev mask=100 dir=false path={self.P}.x\n")
            + f"12-18 14:22:09.005   411   432 I EgtKorinE2E: rt8 ev mask=2 dir=false path={self.P}\n")
        self.assertEqual("rt8 look held_empty looks_before_modify=0 modify_seen=yes create_heard=no",
                         self._line(look))

    def test_no_modify_in_the_trace_says_so(self):
        look = self._script(self.HEAD)
        self.assertEqual("rt8 look held_empty looks_before_modify=0 modify_seen=no create_heard=yes",
                         self._line(look))

    def test_the_arrivals_one_file_cannot_explain_are_counted_per_case(self):
        """A fact for every look case, not judged: how many arrivals EgtKorin called unexplained (each costs a
        recovery), by rule. In a case with no twin, a count above 0 is a false loss to bring for review."""
        end = "12-18 14:22:09.000   411   430 I EgtKorinE2E: rt8 look end case=held_empty\n"
        look = self._script(
            self.HEAD
            + "12-18 14:22:05.000   411   430 I EgtKorinE2E: rt8 arrival unexplained seen=CREATED path=/a/x\n"
            + "12-18 14:22:05.000   411   430 I EgtKorinE2E: rt8 arrival unexplained seen=ENDED path=/a/x\n"
            + "12-18 14:22:05.000   411   430 I EgtKorinE2E: rt8 scan arrival-of-stored-file path=/a/y\n" + end)
        self.assertIn("rt8 look arrivals case=held_empty config=both unexplained_events=2 stored_file=1", look)
        self.assertIn("rt8 look arrivals case=held_empty config=both unexplained_events=0 stored_file=0",
                      self._script(self.HEAD + end))
        # Review m-B: no end line, the case did not trace to its end: not 0.
        self.assertIn("rt8 look arrivals case=held_empty config=both unexplained_events=unknown stored_file=unknown",
                      self._script(self.HEAD))

    def test_the_ms_from_a_folders_event_to_its_observer_are_logged_per_case(self):
        look = self._script(
            self.HEAD
            + "12-18 14:22:05.000   411   430 I EgtKorinE2E: rt8 watch observer_started ms=12 dir=/a\n"
            + "12-18 14:22:05.000   411   430 I EgtKorinE2E: rt8 watch observer_started ms=1400 dir=/b\n")
        self.assertIn("rt8 look observer_started case=held_empty config=both n=2 max_ms=1400", look)


class TableTest(unittest.TestCase):
    """The matrix's table lists every look row, so a failed one turns the column (and the job) red."""

    def test_every_look_row_is_in_the_tables_rows_and_names(self):
        import re
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        listed = re.search(r"^rows=\(([^)]*)\)", script, re.M).group(1).split()
        for rid in lr.ROW_IDS:
            self.assertIn(rid, listed)
            self.assertIn(f"[{rid}]=", script)
        self.assertIn('look_rows.py" "$look_file"', script)


class BudgetTest(unittest.TestCase):
    """Review m-8: the look phase has a wall-clock budget; a case past it logs `verdict=not_run reason=budget` (its row
    fails) instead of the job being killed by its timeout, which would upload no artifact."""

    def test_a_case_past_the_budget_fails_as_not_run(self):
        text = all_green().replace(f"look case=writers config=both {GREEN}",
                                   "look case=writers config=both verdict=not_run reason=budget")
        r = verdicts(text)["t2"]
        self.assertEqual("fail", r.result)
        self.assertIn("budget", r.reason)

    def test_the_script_guards_every_look_run_with_the_budget(self):
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        # Each case its own budget, and one deadline from the job's start and limit.
        self.assertIn("declare -A case_s=(", script)
        self.assertIn('cap="${case_s[$1]:-1200}"', script)
        self.assertIn("JOB_START_EPOCH", script)
        self.assertNotIn("LOOK_OVERDUE", script)
        # stuck_restart, a look run of its own, is the sixth.
        self.assertEqual(6, script.count("verdict=not_run reason=budget\" | tee -a"))


class BudgetGuardRunTest(unittest.TestCase):
    """Re-review m-D: the budget guard run for real. realtime_matrix.sh runs whole with a stand-in
    adb (it answers only the version), `timeout` and `sleep`: with the job's time spent, it starts nothing long (no
    instrumentation, no burst, no reboot), logs every look case `not_run reason=budget`, writes a table where every
    row is red, and ends by itself with 1; with time left, each case runs under its own budget."""

    def _run(self, started_s_ago, limit_min=240):
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                       JOB_LIMIT_MIN=str(limit_min), JOB_START_EPOCH=str(int(time.time()) - started_s_ago))
            env.pop("GITHUB_STEP_SUMMARY", None)
            done = subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"],
                                  env=env, capture_output=True, text=True, timeout=120, check=False)
            out = {n: (Path(d) / "out" / n).read_text(encoding="utf-8")
                   for n in ("look.txt", "realtime-matrix.md", "junit-unclean.txt")}
            return done, calls.read_text(encoding="utf-8"), out

    def test_time_spent_starts_nothing_long_logs_not_run_and_ends_red(self):
        done, calls, out = self._run(started_s_ago=240 * 60)
        self.assertEqual(1, done.returncode, done.stderr[-2000:])
        for long_step in ("am instrument", "svc power reboot", "--method burst", "--method looked_burst",
                          "su 0 kill"):
            self.assertNotIn(long_step, calls)
        cases = ("t0 config=control", "pc config=control", "isdir config=none", "burst config=both",
                 "burst config=walks", "writers config=both", "self_look config=both", "modify config=both")
        for case in cases:
            self.assertIn(f"look case={case} verdict=not_run reason=budget", out["look.txt"])
        self.assertIn("look observers verdict=not_run reason=budget", out["look.txt"])
        self.assertNotIn("look nonutf8 build=debug", out["look.txt"])
        self.assertIn("(not run: deadline)", out["junit-unclean.txt"])
        rows = [ln for ln in out["realtime-matrix.md"].splitlines() if ln.startswith("| ") and "---" not in ln][1:]
        self.assertTrue(rows)
        self.assertTrue(all("| pass |" not in ln for ln in rows), rows)
        self.assertIn("Column NOT green", out["realtime-matrix.md"])

    def test_with_time_left_each_case_runs_under_its_own_budget(self):
        done, calls, out = self._run(started_s_ago=0)
        self.assertEqual(1, done.returncode)
        budgets = {}
        for ln in calls.splitlines():
            if ln.startswith("timeout ") and "am instrument" in ln:
                cls = ln.rsplit("-e class ", 1)[1].split()[0]
                budgets.setdefault(cls.rsplit(".", 1)[1], int(ln.split()[1]))
        self.assertEqual(300, budgets["LookOracleTest#isdir"])
        self.assertEqual(2100, budgets["LookOracleTest#burst"])
        self.assertEqual(1200, budgets["LookOracleTest#writers"])
        self.assertEqual(1800, budgets["LookOracleTest#burst_pending"])
        self.assertEqual(300, budgets["SharedObserverFactTest"])
        self.assertNotIn("LookOracleTest#nonutf8", budgets, "The debug build's probe left the matrix")
        self.assertNotIn("LookOracleTest#nio_names", budgets)
        self.assertNotIn("reason=budget", out["look.txt"])


class NonUtf8LeftoverTest(unittest.TestCase):
    """Facts run ff1f9fd: on API 34 and 35 the folder-mtime measurement's `rm` through the mount left its non-UTF-8 name
    in
    Download (left=1), and every later start of the debug build aborted listing it, so every look case crashed. A name
    left is removed on the lower file system as root."""

    def _run(self, answer):
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls), FAKE_ROOT="1",
                       FAKE_NONUTF8=answer, JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())))
            env.pop("GITHUB_STEP_SUMMARY", None)
            subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"],
                           env=env, capture_output=True, text=True, timeout=120, check=False)
            return calls.read_text(encoding="utf-8")

    def test_a_name_left_by_the_measurement_is_removed_as_root(self):
        calls = self._run("accepted, listed=1 left=1")
        self.assertIn("adb shell rm -rf /data/media/0/Download/egtkorin-nonutf8-*", calls)

    def test_nothing_left_nothing_removed(self):
        calls = self._run("refused: Operation not permitted left=0")
        self.assertNotIn("/data/media/0/Download/egtkorin-nonutf8-*", calls)


class LookAssertOrderTest(unittest.TestCase):
    """Run 1ea358e (the droppers asserted before they dumped, so their rows files were
    empty and the oracle read `row_diff=1`): in LookOracleTest no case asserts before its rows are dumped. A case's
    failures go through `expect` and are asserted by `case()` after its end; only the frame (`case`, `startWatch`,
    `call`, `arm`) and `isdir` (which writes no rows) assert directly; `dumpRows` settles first."""

    ALLOWED = {"case", "startWatch", "call", "arm", "isdir"}

    def _src(self):
        root = Path(__file__).resolve().parent.parent
        return (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt") \
            .read_text(encoding="utf-8")

    def test_only_the_frame_asserts(self):
        import re
        parts = re.split(r"\n    (?:private )?fun (\w+)", self._src())
        asserting = {name for name, body in zip(parts[1::2], parts[2::2])
                     if re.search(r"\bassert(?:True|Equals|NotNull|False)\(", body)}
        self.assertEqual(set(), asserting - self.ALLOWED)

    def test_the_held_cases_dump_their_rows_in_the_finally_before_the_release(self):
        """In the cases that hold a file open, a body that throws (a DB read, a call to the other app)
        still dumps its rows: `dumpRows` runs in the `finally`, before `release`, and a dump that throws still
        releases."""
        import re
        parts = re.split(r"\n    (?:private )?fun (\w+)", self._src())
        bodies = dict(zip(parts[1::2], parts[2::2]))
        for case in ("never_closed", "dropper_late", "dropper_append", "held_empty"):
            body = bodies[case]
            self.assertNotIn("dumpRows(relative)", body, case)
            self.assertRegex(body, r"\} finally \{\n\s+dumpThenRelease\(relative, held\)\n\s+\}", case)
            self.assertNotIn('call("release"', body, case)
        helper = bodies["dumpThenRelease"]
        self.assertRegex(helper, r"try \{\n\s+dumpRows\(relative\)\n\s+\} finally \{\n\s+call\(\"release\", held\)")

    def test_rows_are_dumped_after_a_settle(self):
        import re
        body = re.search(r"private fun dumpRows\(relative: String\)[^{]*\{\n(.*?)\n    }", self._src(), re.S).group(1)
        self.assertEqual("if (!settled) settle()", body.strip().splitlines()[0].strip())


class ClaimReadTest(unittest.TestCase):
    """Run 1ea358e (rows 1/3b: «Tiempo real» shown with `cov_complete=false`, the two read
    from two objects; the reason said «shown» with shown=false): before the arrival, RealtimeMatrixTest judges the
    claim and logs its inputs from one read of the Files tab's state, logs the coverage apart, and its reason says
    «not shown» when the claim was not shown."""

    def _arrive(self):
        import re
        root = Path(__file__).resolve().parent.parent
        src = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/RealtimeMatrixTest.kt") \
            .read_text(encoding="utf-8")
        return src, re.search(r"fun arrive\(.*?\n            val log = recordClaims\(\)", src, re.S).group(0)

    def test_one_read_of_the_state(self):
        import re
        src, arrive = self._arrive()
        self.assertEqual(1, arrive.count("home().value.files"), arrive)
        self.assertNotIn("claimNow()", arrive)
        self.assertRegex(arrive, r"Claim\.of\(state\)")
        self.assertRegex(arrive, r"claimInputs\(state\)")
        inputs = re.search(r"private fun claimInputs\(f: FilesModuleState\): String \{.*?\n    }", src, re.S).group(0)
        self.assertNotIn("home()", inputs)
        self.assertNotIn("coverage", inputs)
        self.assertIn('"rt8 claim before_arrival_coverage $coverage"', arrive)

    def test_the_reason_says_not_shown(self):
        _, arrive = self._arrive()
        self.assertIn('if (before.shown) "shown" else "not shown"', arrive)
        self.assertNotIn('"«Tiempo real» shown before the arrival: $before', arrive)


class MediaSamplesTest(unittest.TestCase):
    """The media rows judge with 500 files or more each (ff1f9fd: 48 by MediaStore, 10 by
    DownloadManager, which judge little); DownloadManager's writers sized for an image that downloads one at a
    time. Counted from LookOracleTest's own constants."""

    def test_writers_media_500_or_more_and_writers_download_sized_for_one_at_a_time(self):
        import re
        root = Path(__file__).resolve().parent.parent
        src = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt") \
            .read_text(encoding="utf-8")

        def const(name):
            return int(re.search(rf"const val {name} = ([0-9_]+)", src).group(1).replace("_", ""))

        def count(name):
            return len(re.search(rf"val {name} = longArrayOf\(([^)]*)\)", src).group(1).split(","))

        self.assertGreaterEqual(count("PAUSES") * const("MEDIA_EACH") * 2, 500, "writers_media")
        # writers_download is sized to end within its bound on an image that downloads one at a time (the
        # 37 images, run 1ea358e: 369 of 500 in 600 s), with a quarter of the bound to spare; still 200 or more.
        x_ms = int(re.search(r"const val X_MS = ([0-9_]+)L?", (root / "android/app/src/main/kotlin/io/github/egt17baa/"
                                                                "egtkorin/files/LookGate.kt").read_text(encoding="utf-8"))
                   .group(1).replace("_", ""))

        def ms(term):
            m = re.fullmatch(r"(LookGate\.X_MS|[0-9_]+)(?: ([-+]) ([0-9_]+))?", term.strip())
            base = x_ms if m.group(1) == "LookGate.X_MS" else int(m.group(1).replace("_", ""))
            delta = int(m.group(3).replace("_", "")) if m.group(2) else 0
            return base - delta if m.group(2) == "-" else base + delta

        pauses = [ms(p) for p in re.search(r"val DOWNLOAD_PAUSES = longArrayOf\(([^)]*)\)", src).group(1).split(",")]
        bound = int(re.search(r"const val DOWNLOAD_BOUND_MS = ([0-9_]+)L", src).group(1).replace("_", ""))
        self.assertEqual(600_000, bound, "no longer bound")
        self.assertLessEqual(const("DOWNLOAD_EACH") * sum(pauses), bound * 3 // 4, "writers_download one at a time")
        self.assertGreaterEqual(len(pauses) * const("DOWNLOAD_EACH"), 200, "writers_download")

    def test_writers_download_stays_at_200_and_logs_its_measured_duration(self):
        """The 500 is lifted for DownloadManager only (an image that downloads one at a time cannot do
        500 within the bound, and the run must not get longer): 200 stays. The case logs how long its downloads took
        next to the bound, so the margin is seen in every run."""
        import re
        root = Path(__file__).resolve().parent.parent
        src = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt") \
            .read_text(encoding="utf-8")
        each = int(re.search(r"const val DOWNLOAD_EACH = ([0-9_]+)", src).group(1).replace("_", ""))
        pauses = len(re.search(r"val DOWNLOAD_PAUSES = longArrayOf\(([^)]*)\)", src).group(1).split(","))
        self.assertEqual(200, each * pauses)
        wait = src[src.index("    private fun awaitDownloads("):]
        wait = wait[:wait.index("\n    }\n") + 1]
        self.assertIn("val start = SystemClock.elapsedRealtime()", wait, "the wait is timed")
        self.assertLess(wait.index("val start = SystemClock.elapsedRealtime()"), wait.index("E2e.waitUntil("))
        self.assertRegex(wait, r'log\(\s*"rt8 look downloads_ended what=\$what n=\$\{ids\.size\} ok=\$ok " \+\s*'
                               r'"duration_ms=\$\{[^}]*elapsedRealtime\(\) - start\} bound_ms=\$DOWNLOAD_BOUND_MS"')


class RootReadsTest(unittest.TestCase):
    """Two readings the shell is refused («Permission denied» on all five versions
    in facts run ff1f9fd) are made by the host as root: the positive control's looker events (stuck_modify) and the
    kernel's max_queued_events."""

    def _calls(self):
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls), FAKE_ROOT="1",
                       JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())))
            env.pop("GITHUB_STEP_SUMMARY", None)
            subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"],
                           env=env, capture_output=True, text=True, timeout=120, check=False)
            return calls.read_text(encoding="utf-8").splitlines()

    def _as_root(self, calls, command):
        self.assertIn(command, calls)
        before = [c for c in calls[:calls.index(command)] if c in ("adb root", "adb unroot")]
        self.assertEqual("adb root", before[-1] if before else None, command)

    def test_the_control_looker_events_are_read_as_root(self):
        self._as_root(self._calls(), "adb shell cat /data/data/io.github.egt17baa.e2ewriter/files/pc-events.txt")

    def test_max_queued_events_is_read_as_root(self):
        self._as_root(self._calls(), "adb shell cat /proc/sys/fs/inotify/max_queued_events")


class ReserveTest(unittest.TestCase):
    """Review: a case's RESERVE comes off the time left before the
    deadline, never off its own cap: its budget is min(cap, deadline - now - reserve). With the deadline far,
    stuck_watched gets its whole cap; near, the reserve cuts it."""

    def _budget(self, seconds_to_deadline):
        import os
        import re
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        margin = 900
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls), FAKE_ROOT="1",
                       JOB_LIMIT_MIN="240", DEADLINE_MARGIN_S=str(margin),
                       JOB_START_EPOCH=str(int(time.time()) + seconds_to_deadline + margin - 240 * 60))
            env.pop("GITHUB_STEP_SUMMARY", None)
            subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"],
                           env=env, capture_output=True, text=True, timeout=120, check=False)
            runs = [c for c in calls.read_text(encoding="utf-8").splitlines()
                    if c.startswith("timeout ") and "LookOracleTest#stuck_watched" in c]
        self.assertEqual(1, len(runs), runs)
        return int(runs[0].split()[1])

    def _script(self):
        import re
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")

        def case_s(name):
            return int(re.search(rf"\[{name}\]=(\d+)", script).group(1))

        reserve = int(re.search(r"\nlook_case stuck_watched both \$\(\(case_s\[nonutf8\] \+ (\d+)\)\)\n",
                                script).group(1)) + case_s("nonutf8")
        return case_s("stuck_watched"), reserve

    def test_far_deadline_the_whole_cap(self):
        cap, _ = self._script()
        self.assertEqual(cap, self._budget(13_500))

    def test_near_deadline_the_reserve_cuts(self):
        cap, reserve = self._script()
        budget = self._budget(reserve + 600)
        self.assertLessEqual(budget, 600)
        self.assertGreater(budget, 600 - 60)
        self.assertLess(budget, cap)


class NotRootedTest(unittest.TestCase):
    """Run 1ea358e (37.2's writers_download oracle `not_run reason=no_adb_root`, the
    cause not logged): when the host is not root, what `adb root`, `id -u` and `adb devices` said is in look.txt."""

    def test_what_adb_said_is_logged(self):
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                       FAKE_ROOT_SAYS="adbd cannot run as root in production builds",
                       JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())))
            env.pop("GITHUB_STEP_SUMMARY", None)
            subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"],
                           env=env, capture_output=True, text=True, timeout=120, check=False)
            look = (Path(d) / "out" / "look.txt").read_text(encoding="utf-8").splitlines()
        said = [ln for ln in look if ln.startswith("rt8 look root case=t0 config=control ")]
        self.assertEqual(1, len(said), look)
        self.assertIn(" rc=0 said=adbd cannot run as root in production builds id_u=2000 ", said[0])
        self.assertIn(" devices=List of devices attached|emulator-5554\tdevice|", said[0])
        self.assertIn("look case=t0 config=control verdict=not_run reason=no_adb_root", look)


class NonUtf8PidTest(unittest.TestCase):
    """Facts run ff1f9fd: `am instrument -w` stops EgtKorin's process when the instrumentation ends («Killing …: stop
    … due to finished inst»), so a pid read after it is always none and the probe failed on all five versions with
    the process alive. The pid compared is the one the test logs at its end, in the same process. The case is two runs
    (two processes), each compared with itself; the main run's pair is said, the
    twin-first run's apart (`twin_pid_*`)."""

    def test_the_pid_after_is_the_one_logged_at_the_tests_end(self):
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            logcat = Path(d) / "logcat.txt"
            logcat.write_text(
                # o-3 (ORD-4405): each run's first line, with its run.
                "12-18 14:21:00.000   300   330 I EgtKorinE2E: rt8 look case=nonutf8 config=both "
                "dir=Download/egtkorin-look-nonutf8-7 pid=300 run=1\n"
                "12-18 14:21:00.000   300   330 I EgtKorinE2E: rt8 look nonutf8 pid=300 debuggable=true "
                "phase=twin_first\n"
                "12-18 14:21:30.000   300   330 I EgtKorinE2E: rt8 look nonutf8 twin_first_done twin_first=none "
                "pid_end=300\n"
                "12-18 14:22:00.000   411   430 I EgtKorinE2E: rt8 look case=nonutf8 config=both "
                "dir=Download/egtkorin-look-nonutf8-7 pid=411 run=2\n"
                "12-18 14:22:00.000   411   430 I EgtKorinE2E: rt8 look nonutf8 pid=411 debuggable=true phase=main\n"
                "12-18 14:22:03.000   411   431 I EgtKorinE2E: rt8 rs unread type=GONE "
                "path=/storage/emulated/0/Download/egtkorin-look-nonutf8-7/x-\u00ff.txt\n"
                "12-18 14:22:04.000   411   431 I EgtKorinE2E: rt8 rs unread type=DUPLICATE "
                "path=/storage/emulated/0/Download/egtkorin-look-nonutf8-7/x-\u00ff.txt\n"
                "12-18 14:22:04.000   411   431 I EgtKorinE2E: rt8 rs unread type=GONE "
                "path=/storage/emulated/0/Download/elsewhere/y.txt\n"
                "12-18 14:22:05.000   411   430 I EgtKorinE2E: rt8 look nonutf8 shell=written listed_utf16=78 "
                "alive=yes pid_end=411\n", encoding="utf-8")
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                       FAKE_LOGCAT=str(logcat), JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())),
                       LOOK_STAMP="7", FAKE_ROOT="1")
            env.pop("GITHUB_STEP_SUMMARY", None)
            nd = Path(d) / "nd.apk"
            nd.write_bytes(b"")
            subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out",
                            str(nd)], env=env, capture_output=True, text=True, timeout=120, check=False)
            look = (Path(d) / "out" / "look.txt").read_text(encoding="utf-8")
        line = next(ln for ln in look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))
        self.assertIn("pid_before=411 pid_after=411 ", line)
        self.assertIn(" twin_pid_before=300 twin_pid_after=300", line)
        self.assertIn(" twin_first_by=none ", line)
        # The `rt8 rs unread` lines that name the case's folder, counted (not another folder's).
        self.assertIn(" unread=2 ", line)


class TwinFirstByTest(unittest.TestCase):
    """The script says who saw the twin first in the twin-first folder (`<dir>/tw`), from the trace's order:
    an arrival rule (`rt8 scan arrival-of-stored-file`, `rt8 arrival unexplained`) or a listing (`rt8 rs unread`,
    `rt8 watch unread`). After a listing doubted the name every event traces `rt8 arrival unexplained` too, so only the
    first line counts."""

    D = "Download/egtkorin-look-nonutf8-7"
    P = "12-18 14:22:0{s}.000   411   431 I EgtKorinE2E: "

    BEGIN = "rt8 look nonutf8 twin_first_write triggers=file-observer"
    END = "rt8 look nonutf8 twin_first=written listed=2"

    def _by(self, lines, before=(), after=(), window=True):
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            logcat = Path(d) / "logcat.txt"
            # o-3 (ORD-4405): each run's first line, with its run.
            head = (self.P.format(s=0) + f"rt8 look case=nonutf8 config=both dir={self.D} pid=300 run=1\n"
                    + self.P.format(s=0) + f"rt8 look case=nonutf8 config=both dir={self.D} pid=411 run=2\n"
                    + self.P.format(s=0) + "rt8 look nonutf8 pid=411 debuggable=false\n")
            tail = self.P.format(s=9) + "rt8 look nonutf8 shell=written alive=yes pid_end=411\n"
            if window:
                lines = [self.BEGIN, *lines, self.END]
            lines = [*before, *lines, *after]
            logcat.write_text(head + "".join(self.P.format(s=min(i + 1, 8)) + ln + "\n"
                                             for i, ln in enumerate(lines)) + tail, encoding="utf-8")
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                       FAKE_LOGCAT=str(logcat), JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())),
                       LOOK_STAMP="7")
            env.pop("GITHUB_STEP_SUMMARY", None)
            nd = Path(d) / "nd.apk"
            nd.write_bytes(b"")
            subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out",
                            str(nd)], env=env, capture_output=True, text=True, timeout=120, check=False)
            look = (Path(d) / "out" / "look.txt").read_text(encoding="utf-8")
        line = next(ln for ln in look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))
        return re.search(r" twin_first_by=(\S+)", line).group(1)

    def test_who_saw_the_twin_first(self):
        tw = f"/storage/emulated/0/{self.D}-tw/tw"  # the folder the device test writes (H-D)
        rule_b = f"rt8 scan arrival-of-stored-file path={tw}/x"
        rule_a = f"rt8 arrival unexplained seen=CREATED path={tw}/x"
        listed = f"rt8 rs unread type=DUPLICATE path={tw}/x"
        walked = f"rt8 watch unread dir={tw}"
        self.assertEqual("rule", self._by([rule_b, listed]))
        self.assertEqual("rule", self._by([rule_a, walked]))
        self.assertEqual("listing", self._by([listed, rule_a]))
        self.assertEqual("listing", self._by([walked, rule_b]))
        self.assertEqual("none", self._by([]))
        # Another folder's lines (the watched folder itself, the stage below it) say nothing of the twin-first one.
        other = f"/storage/emulated/0/{self.D}"
        self.assertEqual("none", self._by([f"rt8 rs unread type=GONE path={other}/x",
                                           f"rt8 arrival unexplained seen=CREATED path={other}/stage/deep/tw/x"]))
        # The pre-H-D folder (`<dir>/tw`) and the twin-first folder's own stage are not the twin-first one.
        self.assertEqual("none", self._by([f"rt8 arrival unexplained seen=CREATED path={other}/tw/x",
                                           f"rt8 watch unread dir={other}/tw",
                                           f"rt8 arrival unexplained seen=CREATED path={other}-tw/stage/deep/tw/x"]))
        # Minor m-A (3): `<dir>/tw/`, not the bare prefix.
        self.assertEqual("none", self._by([f"rt8 arrival unexplained seen=CREATED path={tw}x/x",
                                           f"rt8 watch unread dir={tw}x"]))

    def test_only_the_judged_window_counts(self):
        """Minor m-A (1): only the trace between the test's marker (logged just before the unreadable file is
        written) and the phase's end line (`rt8 look nonutf8 twin_first=`, logged before the clean-up) is read. The
        clean-up's own `DELETE` on a name a walk doubted traces `rt8 arrival unexplained seen=ENDED`: it is no rule
        seeing the twin."""
        tw = f"/storage/emulated/0/{self.D}-tw/tw"  # the folder the device test writes (H-D)
        ended = f"rt8 arrival unexplained seen=ENDED path={tw}/x"
        rule_b = f"rt8 scan arrival-of-stored-file path={tw}/x"
        self.assertEqual("none", self._by([], after=[ended]))
        self.assertEqual("none", self._by([], before=[rule_b]))
        self.assertEqual("listing", self._by([f"rt8 watch unread dir={tw}"], before=[rule_b], after=[ended]))
        # No marker, or no end line: no window, nothing is read.
        self.assertEqual("none", self._by([rule_b], window=False))
        self.assertEqual("none", self._by([self.BEGIN, rule_b], window=False))
        self.assertEqual("none", self._by([rule_b, self.END], window=False))

    def test_the_test_logs_the_marker_just_before_the_write(self):
        test = (Path(__file__).resolve().parent.parent / "android/app/src/androidTest/kotlin/io/github/egt17baa/"
                "egtkorin/files/LookOracleTest.kt").read_text(encoding="utf-8")
        first = test[test.index("    private fun twinFirst("):]
        first = first[:first.index("\n    }\n")]
        self.assertIn('log("rt8 look nonutf8 twin_first_write triggers=$armed")\n'
                      "            val said = writeNonUtf8(tw)\n", first)
        # The twin-first folder is removed, and checked, by the caller after this phase's last line.
        self.assertLess(first.index('log("rt8 look nonutf8 twin_first=$said'), first.rindex("return TwinFirst(said"))
        # The shell's try is logged there; the script removes the folder as root after the run.
        self.assertLess(test.index("val first = twinFirst(dir, state, shown)"),
                        test.index("cleanTwinFolder(twinFolder(dir))"))

    def test_the_script_reads_the_folder_the_test_writes(self):
        """The twin-first reader looks in the folder the device test writes the twin into. Since H-D the test
        writes it into `File(twinFolder(dir), "tw")`, with `twinFolder(dir) = File(dir.path + "<suffix>")`; the
        script's window must match that same `<dir><suffix>/tw`, or every run reads `twin_first_by=none`."""
        root = Path(__file__).resolve().parent.parent
        test = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/"
                "LookOracleTest.kt").read_text(encoding="utf-8")
        suffix = re.search(r'private fun twinFolder\(dir: File\): File = File\(dir\.path \+ "([^"]*)"\)', test)
        self.assertIsNotNone(suffix, "twinFolder(dir) no longer reads File(dir.path + \"...\")")
        first = test[test.index("    private fun twinFirst("):]
        first = first[:first.index("\n    }\n")]
        self.assertRegex(first, r"val base = twinFolder\(dir\)")
        child = re.search(r'val tw = File\(base, "([^"]+)"\)', first)
        self.assertIsNotNone(child, "twinFirst() no longer writes the twin into File(base, \"...\")")
        written = f"{suffix.group(1)}/{child.group(1)}"
        script = (root / "scripts/realtime_matrix.sh").read_text(encoding="utf-8")
        read = re.findall(r'awk -v a="\$dir([^"]*)/" -v b="\$dir([^"]*)"', script)
        self.assertEqual(1, len(read), read)
        self.assertEqual((written, written), read[0])


class ArrivalsRowTest(unittest.TestCase):
    """Every look case with no twin logs how many arrivals EgtKorin called unexplained (each costs a
    recovery and «Tiempo real» for its pass). A count above 0 there is a false loss: red, and it goes
    for review."""

    LINE = "rt8 look arrivals case=writers config=both unexplained_events=0 stored_file=0"

    def test_no_unexplained_arrival_in_any_case_passes(self):
        self.assertIn("arrivals", lr.ROW_IDS)
        self.assertEqual("pass", verdicts(all_green())["arrivals"].result)

    def test_a_count_above_0_in_a_case_with_no_twin_is_red_and_names_the_case(self):
        for bad in (self.LINE.replace("unexplained_events=0", "unexplained_events=3"),
                    self.LINE.replace("stored_file=0", "stored_file=1")):
            r = verdicts(all_green().replace(self.LINE, bad))["arrivals"]
            self.assertEqual("fail", r.result, bad)
            self.assertIn("writers/both", r.reason)
            self.assertNotIn("held_empty", r.reason)

    def test_no_line_at_all_is_not_run(self):
        text = "\n".join(ln for ln in all_green().splitlines() if not ln.startswith("rt8 look arrivals ")) + "\n"
        r = verdicts(text)["arrivals"]
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)

    def test_a_count_that_is_not_a_number_is_red(self):
        for field in ("unexplained_events", "stored_file"):
            for bad in ("", "x", "unknown", "00"):
                line = self.LINE.replace(f"{field}=0", f"{field}={bad}")
                r = verdicts(all_green().replace(self.LINE, line))["arrivals"]
                self.assertEqual("fail", r.result, line)
                self.assertIn("writers/both", r.reason)
            r = verdicts(all_green().replace(self.LINE, self.LINE.replace(f" {field}=0", "")))["arrivals"]
            self.assertEqual("fail", r.result, field)

    def test_every_case_needs_its_own_line(self):
        """Minor m-B: a case skipped (budget) or whose line is missing has no evidence: the row does not say
        «0 in each» for it."""
        for case, config in lr.ORACLE_CASES.values():
            gone = f"rt8 look arrivals case={case} config={config} unexplained_events=0 stored_file=0\n"
            self.assertIn(gone, all_green())
            r = verdicts(all_green().replace(gone, ""))["arrivals"]
            self.assertEqual("fail", r.result, case)
            self.assertIn(f"{case}/{config}", r.reason)
            self.assertIn("no line", r.reason)

    def test_a_trace_without_the_cases_own_lines_counts_unknown(self):
        """Minor m-B: an empty trace (logcat failed, or the test died before tracing) is not 0: unless the trace
        holds the case's `rt8 look case=` and `rt8 look end case=` lines, the script writes `unknown`."""
        import os
        import subprocess
        import tempfile
        import time
        root = Path(__file__).resolve().parent.parent
        p = "12-18 14:22:01.000   411   431 I EgtKorinE2E: "
        start = p + "rt8 look case=writers config=both dir=Download/x\n"
        hit = p + "rt8 arrival unexplained seen=CREATED path=/storage/emulated/0/Download/x/a\n"
        end = p + "rt8 look end case=writers\n"
        want = {"": "unknown", start + hit: "unknown", hit + end: "unknown", start + end: "0", start + hit + end: "1"}
        for trace, events in want.items():
            with tempfile.TemporaryDirectory() as d:
                calls = _stand_ins(Path(d))
                fake = Path(d) / "trace.txt"
                fake.write_text(trace, encoding="utf-8")
                env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                           FAKE_LOOK_TRACE=str(fake), JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())))
                env.pop("GITHUB_STEP_SUMMARY", None)
                subprocess.run(["bash", str(root / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"],
                               env=env, capture_output=True, text=True, timeout=120, check=False)
                look = (Path(d) / "out" / "look.txt").read_text(encoding="utf-8")
            line = next(ln for ln in look.splitlines() if ln.startswith("rt8 look arrivals case=writers config=both "))
            stored = "unknown" if events == "unknown" else "0"
            self.assertTrue(line.endswith(f" unexplained_events={events} stored_file={stored}"), (trace, line))
            other = next(ln for ln in look.splitlines() if ln.startswith("rt8 look arrivals case=modify "))
            self.assertIn("unexplained_events=unknown stored_file=unknown", other)
            # isdir is no case of the watch (a test FileObserver in the app's own folder; it logs no `rt8 look case=`
            # line): it has no arrivals line, which would read `unknown` and be red for ever.
            self.assertNotIn("rt8 look arrivals case=isdir ", look)
        r = verdicts(all_green().replace(self.LINE, self.LINE.replace("=0", "=unknown")))["arrivals"]
        self.assertEqual("fail", r.result)
        self.assertIn("writers/both", r.reason)

    def test_the_twin_case_logs_no_such_line(self):
        """The non-UTF-8 case is the one with a twin: it does not go through look_case, so it has no arrivals line."""
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        probe = script[script.index("\nnonutf8_probe() {"):]
        probe = probe[:probe.index("\n}\n")]
        self.assertNotIn("arrivals ", probe)
        case = script[script.index("\nlook_case() {"):]
        self.assertIn('\n  [ "$1" = isdir ] || arrivals "$1" "$2" "$trace"\n', case[:case.index("\n}\n")])


class FreshRowsTest(unittest.TestCase):
    """Facts run ff1f9fd: never_closed (T3) and self_look dumped no rows, so the oracle compared their files with the
    rows the case before them (modify) had dumped: `row_diff=1` for a file whose own row was COMPLETE and whole. Every
    case judged with rows dumps its own, and a case starts with no dump of an earlier one."""

    def _cases(self):
        import re
        root = Path(__file__).resolve().parent.parent
        test = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt"
                ).read_text(encoding="utf-8")
        bodies = re.split(r"\n    @Test\n", test)
        found = ((re.search(r'case\("([a-z_]+)"[,)]', b), b) for b in bodies)
        return test, {m.group(1): b for m, b in found if m}

    def test_every_case_the_oracle_judges_with_rows_dumps_its_own(self):
        test, cases = self._cases()
        judged = {case for case, _ in lr.ORACLE_CASES.values()}
        for case in judged:
            self.assertIn(case, cases)
            # The cases that hold a file dump in their `finally` (dumpThenRelease).
            # A case with a looker dumps in `looked`, before the looker stops.
            self.assertRegex(cases[case], r"\b(dump(Rows|ThenRelease)?|looked)\(", case)

    def test_a_case_starts_with_no_earlier_dump(self):
        test, _ = self._cases()
        start = test.index("    private fun case(")
        body = test[start:test.index("\n    }\n", start)]
        self.assertIn('File(out, "rows.txt").delete()', body)


class OverdueJobTest(unittest.TestCase):
    """`overdue` in its own job on 34 and 37.2; both artifact steps run whatever the
    outcome; both jobs give their scripts the job's start and limit."""

    def test_overdue_has_its_own_job_and_the_uploads_always_run(self):
        root = Path(__file__).resolve().parent.parent
        wf = (root / ".github" / "workflows" / "android.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/look_overdue.sh", wf)
        self.assertTrue((root / "scripts" / "look_overdue.sh").exists())
        self.assertIn("if: ${{ always() && steps.realtime_matrix.outcome != 'skipped' }}", wf)
        self.assertIn("if: ${{ always() && steps.overdue.outcome != 'skipped' }}", wf)
        self.assertEqual(2, wf.count('echo "JOB_START_EPOCH=$(date +%s)" >> "$GITHUB_ENV"'))

    def _overdue_job(self, wf):
        start = wf.index("\n  overdue:\n")
        end = wf.index("\n  prueba:\n", start)
        return wf[start:end]

    def test_overdue_really_runs_on_34_and_37_2_in_its_own_job_and_budget(self):
        """Re-review m-E: the observation is not left to what the matrix's budget leaves over. Its
        job needs only the build, runs on exactly 34 and 37.2, and its own limit and the script's cap hold the whole
        observation (LookOracleTest's three phases) with the emulator's boot."""
        import re
        root = Path(__file__).resolve().parent.parent
        wf = (root / ".github" / "workflows" / "android.yml").read_text(encoding="utf-8")
        job = self._overdue_job(wf)
        self.assertIn("    needs: build\n", job)
        self.assertEqual(["34", "37.2"], re.findall(r'- api-level: "([^"]+)"', job))
        self.assertIn("scripts/look_overdue.sh", job)
        limit_min = int(re.search(r"timeout-minutes: (\d+)", job).group(1))
        self.assertIn(f'JOB_LIMIT_MIN: "{limit_min}"', job)
        # Nowhere else: the matrix no longer runs it, so nothing there can skip it.
        self.assertNotIn("LookOracleTest#overdue", (root / "scripts" / "realtime_matrix.sh").read_text(encoding="utf-8"))
        # Once, and once in the second try of an emulator that did not start (test_emulator_boot.py).
        self.assertEqual(2, wf.count("bash scripts/look_overdue.sh"))
        self.assertEqual(1, wf.count("script: date > ${{ runner.temp }}/started-overdue && rc=0; "))
        test = (root / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt"
                ).read_text(encoding="utf-8")

        def ms(name):
            expr = re.search(rf"const val {name} = ([0-9_ *]+)L", test).group(1).replace("_", "")
            total = 1
            for factor in expr.split("*"):
                total *= int(factor)
            return total

        observation_s = (ms("OVERDUE_FIRST_PASS_MS") + ms("OVERDUE_START_MS") + ms("OVERDUE_IDLE_MS")
                         + ms("OVERDUE_CLEAR_MS")) // 1000
        script = (root / "scripts" / "look_overdue.sh").read_text(encoding="utf-8")
        cap = int(re.search(r'\[ "\$left" -gt (\d+) \] && left=', script).group(1))
        margin = int(re.search(r"DEADLINE_MARGIN_S:-(\d+)", script).group(1))
        boot_s, install_s = 900, 300
        self.assertGreaterEqual(cap, observation_s + install_s, "the script's cap cuts the observation")
        self.assertGreaterEqual(limit_min * 60 - margin - boot_s, observation_s + install_s,
                                "the job's limit cuts the observation after a slow boot")

    def test_the_overdue_script_runs_the_observation_under_its_own_budget(self):
        """The script itself, with a stand-in adb: it installs both APKs, runs LookOracleTest#overdue named by
        `-e e2eLook overdue` under a timeout that holds the observation, and fails when no line came back."""
        import os
        import subprocess
        import tempfile
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                       JOB_LIMIT_MIN="120", JOB_START_EPOCH=str(int(__import__("time").time())))
            done = subprocess.run(["bash", str(root / "scripts" / "look_overdue.sh"), "/apks", f"{d}/out"],
                                  env=env, capture_output=True, text=True, timeout=60, check=False)
            log = calls.read_text(encoding="utf-8")
        self.assertEqual(1, done.returncode, done.stdout + done.stderr)
        self.assertIn("did not run to its end", done.stdout)
        self.assertIn("adb install -r /apks/debug/app-debug.apk", log)
        self.assertIn("adb install -r /apks/androidTest/debug/app-debug-androidTest.apk", log)
        line = next(ln for ln in log.splitlines() if "am instrument" in ln)
        self.assertIn("-e e2eLook overdue", line)
        self.assertIn("LookOracleTest#overdue", line)
        budget = int(next(ln for ln in log.splitlines() if ln.startswith("timeout ")).split()[1])
        self.assertGreaterEqual(budget, 4560)

    def _observed(self, trace):
        import os
        import subprocess
        import tempfile
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d:
            calls = _stand_ins(Path(d))
            # The real sleep: the script stops its background logcat 2 s after the test (no race with its copy).
            (Path(d) / "bin" / "sleep").unlink()
            (Path(d) / "trace.txt").write_text(trace, encoding="utf-8")
            env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls),
                       FAKE_TRACE=f"{d}/trace.txt", FAKE_INSTRUMENT="OK (1 test)",
                       JOB_LIMIT_MIN="120", JOB_START_EPOCH=str(int(__import__("time").time())))
            env.pop("GITHUB_STEP_SUMMARY", None)
            return subprocess.run(["bash", str(root / "scripts" / "look_overdue.sh"), "/apks", f"{d}/out"],
                                  env=env, capture_output=True, text=True, timeout=60, check=False)

    def test_the_observation_counts_only_with_the_first_full_pass_done(self):
        """In ff1f9fd the first full pass was pending throughout, so the card never got to
        show the overdue line. The observation runs after the first pass; without it, the job fails."""
        seen = "I EgtKorinE2E: rt8 look overdue phase=start t_s=1 watch=x\n" \
               "I EgtKorinE2E: rt8 look overdue cleared_after_s=0 still=false\n"
        pending = self._observed(seen)
        self.assertEqual(1, pending.returncode, pending.stdout)
        self.assertIn("first full pass", pending.stdout)
        done = self._observed("I EgtKorinE2E: rt8 look overdue first_pass done=yes ms=40000 runs=1\n"
                              "I EgtKorinE2E: rt8 look overdue check_ran stamp_el_ms=956000 boot=3 el_ms=956500 "
                              "card=files_card_realtime\n" + seen)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)


    def test_an_observation_with_no_check_seen_or_no_time_is_unjudged_and_fails(self):
        """The judgement needs a check that ran and the card's device time; without either, it fails."""
        head = "I EgtKorinE2E: rt8 look overdue first_pass done=yes ms=40000 runs=1\n"
        tail = "I EgtKorinE2E: rt8 look overdue cleared_after_s=0 still=false\n"
        none = self._observed(head + tail)
        self.assertEqual(1, none.returncode, none.stdout)
        self.assertIn("no 15-minute check was seen", none.stdout)
        untimed = self._observed(head + "I EgtKorinE2E: rt8 look overdue check_ran stamp_el_ms=956000 boot=3 "
                                 "el_ms=956500 card=files_card_realtime\n"
                                 "I EgtKorinE2E: rt8 look overdue phase=idle t_s=900 "
                                 "card=files_card_periodic_overdue notifications=[]\n" + tail)
        self.assertEqual(1, untimed.returncode, untimed.stdout)
        self.assertIn("unjudged: ", untimed.stdout)

    def test_only_a_check_from_before_the_observation_is_unjudged_and_fails(self):
        """Review m-1: the stamp the card already holds when the observation starts is a check from before it
        (`check_before`), not one that ran during it; with only that, nothing was judged, and the job fails."""
        head = "I EgtKorinE2E: rt8 look overdue first_pass done=yes ms=40000 runs=1\n"
        tail = "I EgtKorinE2E: rt8 look overdue cleared_after_s=0 still=false\n"
        before = self._observed(head + "I EgtKorinE2E: rt8 look overdue check_before stamp_el_ms=956000 boot=3\n" + tail)
        self.assertEqual(1, before.returncode, before.stdout)
        self.assertIn("no 15-minute check was seen", before.stdout)

    def test_the_device_test_logs_the_stamp_held_at_the_start_as_a_check_before(self):
        """Review m-1: LookOracleTest#overdue logs the stamp held when the observation starts as
        `check_before`, and `check_ran` only for a stamp that changed during the observation."""
        root = Path(__file__).resolve().parent.parent
        test = (root / "android" / "app" / "src" / "androidTest" / "kotlin" / "io" / "github" / "egt17baa"
                / "egtkorin" / "files" / "LookOracleTest.kt").read_text(encoding="utf-8")
        body = test[test.index("fun overdue()"):test.index("private fun firstPass(")]
        self.assertIn('"rt8 look overdue check_before $at"', body)
        self.assertIn('"rt8 look overdue check_ran $at"', body)
        self.assertIn('"stamp_el_ms=${stamp.elapsedMs} boot=${stamp.boot} "', body)
        self.assertIn("var seenStart = false", body)

    def test_the_device_test_logs_the_card_at_each_check_and_polls_fast_after_it(self):
        """Review m-2: each check line carries when it was seen and the card then, from the same snapshot,
        and the idle phase polls at POLL_MS for 70 s after a new stamp, so the minute after a check is observed."""
        root = Path(__file__).resolve().parent.parent
        test = (root / "android" / "app" / "src" / "androidTest" / "kotlin" / "io" / "github" / "egt17baa"
                / "egtkorin" / "files" / "LookOracleTest.kt").read_text(encoding="utf-8")
        body = test[test.index("fun overdue()"):test.index("private fun firstPass(")]
        self.assertIn("el_ms=${SystemClock.elapsedRealtime()} card=$card", body)
        self.assertIn("fastUntil = SystemClock.elapsedRealtime() + CHECK_FAST_MS", body)
        self.assertIn("SystemClock.sleep(if (SystemClock.elapsedRealtime() < fastUntil) POLL_MS else IDLE_POLL_MS)",
                      body)
        self.assertIn("const val CHECK_FAST_MS = 70_000L", test)

    _HEAD = "I EgtKorinE2E: rt8 look overdue first_pass done=yes ms=40000 runs=1\n"
    _TAIL = "I EgtKorinE2E: rt8 look overdue cleared_after_s=0 still=false\n"

    @staticmethod
    def _ran(seen_ms, card="files_card_realtime", kind="check_ran"):
        """A check as the device test logs it: its stamp (956 000), when the test saw it and the card then."""
        return f"I EgtKorinE2E: rt8 look overdue {kind} stamp_el_ms=956000 boot=3 el_ms={seen_ms} card={card}\n"

    @staticmethod
    def _card(el_ms, card="files_card_periodic_overdue"):
        return (f"I EgtKorinE2E: rt8 look overdue phase=idle t_s=900 watch=REALTIME overdue=x card={card} "
                f"gap_text=x notifications=[] el_ms={el_ms}\n")

    def test_the_card_overdue_within_a_minute_after_a_check_that_ran_fails_the_job(self):
        """In 1ea358e the card read «atrasada» 6 s after every 15-minute check
        and the job passed. The observation stays, and the job fails when the card reads overdue within a minute
        (device monotonic time) after a check that ran; an overdue card before a check, or long after it, is not."""
        head, tail, ran, card = self._HEAD, self._TAIL, self._ran, self._card
        # The run's own shape: the card seen with the new stamp already reads overdue (one state change), 6 s after it.
        bad = self._observed(head + card(900_000, "files_card_realtime") + ran(962_000, "files_card_periodic_overdue")
                             + tail)
        self.assertEqual(1, bad.returncode, bad.stdout + bad.stderr)
        self.assertIn("overdue within a minute after a check that ran", bad.stdout)
        edge = self._observed(head + ran(956_500) + card(1_016_000) + tail)
        self.assertEqual(1, edge.returncode, edge.stdout + edge.stderr)
        for fine in (head + card(900_000, "files_card_realtime") + ran(956_500) + card(1_016_001) + tail,
                     head + ran(956_500) + card(956_000 + 46 * 60_000) + tail):
            done = self._observed(fine)
            self.assertEqual(0, done.returncode, fine + done.stdout + done.stderr)

    def test_a_card_already_overdue_that_stays_overdue_after_a_check_fails_the_job(self):
        """Review m-2: the card's state in the minute after a check is judged, not only its changes. A card
        overdue before the check (legitimately, after the forced idle) that still reads overdue when the check is seen
        logs no new line, and must fail; one that clears with the check passes."""
        head, tail, ran, card = self._HEAD, self._TAIL, self._ran, self._card
        stays = self._observed(head + card(900_000) + ran(960_000, "files_card_periodic_overdue") + tail)
        self.assertEqual(1, stays.returncode, stays.stdout + stays.stderr)
        self.assertIn("overdue within a minute after a check that ran", stays.stdout)
        clears = self._observed(head + card(900_000) + ran(960_000) + card(960_000, "files_card_realtime") + tail)
        self.assertEqual(0, clears.returncode, clears.stdout + clears.stderr)
        # A check from before the observation is judged the same way (it only does not count as one that ran).
        early = self._observed(head + ran(950_000, kind="check_before") + ran(980_000, "files_card_periodic_overdue")
                               + tail)
        self.assertEqual(1, early.returncode, early.stdout)

    def test_a_check_with_no_time_or_seen_too_late_is_unjudged_and_fails(self):
        """Review m-2: a check line without the time it was seen and the card then, or seen more than a
        minute after its stamp (no part of its minute observed), leaves that minute unjudged: the job fails."""
        head, tail = self._HEAD, self._TAIL
        bare = self._observed(head + "I EgtKorinE2E: rt8 look overdue check_ran stamp_el_ms=956000 boot=3\n" + tail)
        self.assertEqual(1, bare.returncode, bare.stdout)
        self.assertIn("unjudged: ", bare.stdout)
        late = self._observed(head + self._ran(1_016_001) + tail)
        self.assertEqual(1, late.returncode, late.stdout)
        self.assertIn("unjudged: ", late.stdout)

def _stand_ins(d):
    """A stand-in `adb` (answers the version, nothing else), `timeout` and `sleep`, each logging its call."""
    calls = d / "calls.txt"
    calls.write_text("", encoding="utf-8")
    (d / "bin").mkdir()
    (d / "bin" / "adb").write_text(
        '#!/usr/bin/env bash\necho "adb $*" >> "$FAKE_LOG"\n'
        'case "$*" in "shell getprop ro.build.version.sdk") echo 34 ;; "shell getprop ro.build.version.release") '
        'echo 14 ;; "shell date +%s") date +%s ;;\n'
        '  "shell id -u") if [ -n "${FAKE_ROOT:-}" ]; then echo 0; else echo 2000; fi ;;\n'
        '  "root") [ -n "${FAKE_ROOT_SAYS:-}" ] && echo "$FAKE_ROOT_SAYS" ;;\n'
        '  "devices") printf "List of devices attached\\nemulator-5554\\tdevice\\n" ;;\n'
        '  *egtkorin-nonutf8-*printf*) [ -n "${FAKE_NONUTF8:-}" ] && echo "$FAKE_NONUTF8" ;;\n'
        '  *"echo \\"left="*/data/media/0/*) [ -n "${FAKE_ROOT:-}" ] && echo "left=0 dir=no" ;;\n'
        '  "logcat -d -v threadtime -b main -b system -b crash") [ -n "${FAKE_LOGCAT:-}" ] && cat "$FAKE_LOGCAT" ;;\n'
        '  "logcat -v threadtime -s EgtKorinE2E:I") [ -n "${FAKE_TRACE:-}" ] && cat "$FAKE_TRACE" ;;\n'
        '  "logcat -d -v threadtime -s EgtKorinE2E:I") [ -n "${FAKE_LOOK_TRACE:-}" ] && cat "$FAKE_LOOK_TRACE" ;;\n'
        '  *"am instrument"*) [ -n "${FAKE_INSTRUMENT:-}" ] && echo "$FAKE_INSTRUMENT" ;;'
        ' esac\nexit 0\n',
        encoding="utf-8")
    (d / "bin" / "timeout").write_text('#!/usr/bin/env bash\necho "timeout $*" >> "$FAKE_LOG"\nshift\nexec "$@"\n',
                                       encoding="utf-8")
    (d / "bin" / "sleep").write_text('#!/bin/sh\necho "sleep $*" >> "$FAKE_LOG"\n', encoding="utf-8")
    for f in (d / "bin").iterdir():
        f.chmod(0o755)
    return calls


class MainTest(unittest.TestCase):
    def test_main_prints_one_line_per_row(self):
        import io
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "look.txt"
            p.write_text(all_green(), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = lr.main([str(p)])
        self.assertEqual(0, rc)
        self.assertEqual(len(lr.ROW_IDS), len(buf.getvalue().splitlines()))


if __name__ == "__main__":
    unittest.main()
