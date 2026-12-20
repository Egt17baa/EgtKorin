#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for e2e_faults.py (Task 6d, Task 7; director decisions 6 §4, §5 n-1 to n-3): made-up log excerpts in the
formats of AOSP's AndroidRuntime, libc, debuggerd, tombstoned, ActivityManager (and its event log), lmkd and the
kernel low-memory killer."""
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_faults as ef  # noqa: E402

PKG = "io.github.egt17baa.egtkorin"
TARGET = "io.github.egt17baa.egtkorin.e2etarget"
MAIN, ANALYZER = "4845", "4901"
T = "12-11 04:00:00.%03d  1708  1708 "
STARTS = [
    T % 1 + "I ActivityManager: Start proc %s:%s/u0a77 for added application %s" % (MAIN, PKG, PKG),
    T % 2 + "I ActivityManager: Start proc %s:%s:analyzer/u0i39 for service %s/.analyzer" % (ANALYZER, PKG, PKG),
    T % 3 + "I ActivityManager: Start proc 5001:%s/u0a80 for broadcast %s/.Receiver" % (TARGET, TARGET),
]
OLD = [T % 0 + "I EgtKorinE2E: an earlier step"]


def line(n, text):
    return T % (100 + n) + text


def run(added, passed=True, died=False, mode="stress", kernel=((), ()), before=OLD):
    after = list(before) + STARTS + list(added)
    k_before, k_after = (None, None) if kernel is None else (list(kernel[0]), list(kernel[1]))
    return ef.classify(PKG, mode, before, after, passed, died, k_before, k_after)


def native_crash(pid, name, n=0):
    return [
        line(n, "F libc    : Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid %s (Binder:%s_2), pid %s (%s)"
             % (pid, pid, pid, name[-15:])),
        line(n + 1, "I tombstoned: received crash request for pid %s" % pid),
        line(n + 2, "F DEBUG   : pid: %s, tid: %s, name: Binder:%s_2  >>> %s <<<" % (pid, pid, pid, name)),
        line(n + 3, "E tombstoned: Tombstone written to: /data/tombstones/tombstone_03"),
    ]


def declare(process, count, kind="signal", n=90):
    return line(n, "I EgtKorinE2E: e2e-declared-fault process=%s kind=%s count=%d what=made up" % (process, kind, count))


def died(pid, name, n=60):
    return line(n, "I ActivityManager: Process %s (pid %s) has died: fg  SVC" % (name, pid))


LMKD_MAIN = line(50, "I lowmemorykiller: Kill '%s' (%s), uid 10077, oom_score_adj 0 to free 90000kB rss" % (PKG, MAIN))
DIED_TOP = line(51, "I ActivityManager: Process %s (pid %s) has died: fg  TOP" % (PKG, MAIN))


class Faults(unittest.TestCase):
    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))

    def test_no_fault_is_green(self):
        self.assertVerdict(ef.GREEN, run([line(1, "I EgtKorinE2E: AppScanWorkerEndToEndTest passed x")]))

    def test_java_crash_of_main_on_a_passed_run_is_red(self):
        added = [line(1, "E AndroidRuntime: FATAL EXCEPTION: main"),
                 line(2, "E AndroidRuntime: Process: %s, PID: %s" % (PKG, MAIN))]
        self.assertVerdict(ef.RED, run(added))

    def test_analyzer_native_crash_on_a_passed_run_is_red(self):
        self.assertVerdict(ef.RED, run(native_crash(ANALYZER, PKG + ":analyzer")))

    def test_fatal_signal_alone_is_found_by_pid(self):
        self.assertVerdict(ef.RED, run(native_crash(ANALYZER, PKG + ":analyzer")[:1]))

    def test_tombstone_alone_is_found_by_pid(self):
        self.assertVerdict(ef.RED, run([line(1, "I tombstoned: received crash request for pid %s" % MAIN)]))

    def test_declared_analyzer_crash_is_green(self):
        # Fatal signal, tombstone and debuggerd lines of one pid are one fault.
        self.assertVerdict(ef.GREEN, run([declare("analyzer", 1)] + native_crash(ANALYZER, PKG + ":analyzer")))

    def test_declared_fault_that_did_not_happen_is_red(self):
        self.assertVerdict(ef.RED, run([declare("analyzer", 1)]))

    def test_more_faults_than_declared_is_red(self):
        added = [declare("analyzer", 1), line(5, "I ActivityManager: Start proc 4950:%s:analyzer/u0i40 for s" % PKG)]
        added += native_crash(ANALYZER, PKG + ":analyzer", 10) + native_crash("4950", PKG + ":analyzer", 20)
        self.assertVerdict(ef.RED, run(added))

    def test_declared_for_another_process_is_red(self):
        self.assertVerdict(ef.RED, run([declare("main", 1)] + native_crash(ANALYZER, PKG + ":analyzer")))

    def test_marker_outside_the_e2e_tag_is_not_a_declaration(self):
        added = [line(1, "I SomeoneElse: e2e-declared-fault process=analyzer kind=signal count=1 what=x")]
        added += native_crash(ANALYZER, PKG + ":analyzer")
        self.assertVerdict(ef.RED, run(added))

    def test_anr_of_the_app_is_red(self):
        added = [line(1, "E ActivityManager: ANR in %s (%s/.MainActivity)" % (PKG, PKG)),
                 line(2, "E ActivityManager: PID: %s" % MAIN)]
        self.assertVerdict(ef.RED, run(added))

    def test_anr_line_at_the_end_of_the_line_is_red(self):
        self.assertVerdict(ef.RED, run([line(1, "E ActivityManager: ANR in %s" % PKG)]))

    def test_anr_of_the_target_app_is_not_the_apps(self):
        # Review 2 m-g: the pattern ends at the package name.
        added = [line(1, "E ActivityManager: ANR in %s (%s/.Main)" % (TARGET, TARGET)),
                 line(2, "E ActivityManager: PID: 5001")]
        self.assertVerdict(ef.GREEN, run(added))

    def test_crashes_of_other_apps_do_not_count(self):
        added = [line(1, "E AndroidRuntime: Process: %s, PID: 5001" % TARGET),
                 line(2, "E AndroidRuntime: Process: com.android.nfc, PID: 777")]
        added += native_crash("5001", TARGET, 10) + native_crash("888", "com.android.nfc", 20)
        self.assertVerdict(ef.GREEN, run(added))

    def test_lines_already_there_before_the_run_do_not_count(self):
        crash = line(1, "E AndroidRuntime: Process: %s, PID: %s" % (PKG, MAIN))
        self.assertVerdict(ef.GREEN, run([crash], before=OLD + [crash]))

    def test_analyzer_unbind_kill_is_not_a_fault(self):
        added = [line(1, "I ActivityManager: Killing %s:%s:analyzer/u0i39 (adj 0): isolated not needed"
                      % (ANALYZER, PKG)), died(ANALYZER, PKG + ":analyzer")]
        self.assertVerdict(ef.GREEN, run(added))

    def test_am_kill_event_explains_a_death(self):
        added = [line(1, "I am_kill : [0,%s,%s:analyzer,0,isolated not needed]" % (ANALYZER, PKG)),
                 line(2, "I am_proc_died: [0,%s,%s:analyzer,0,19]" % (ANALYZER, PKG))]
        self.assertVerdict(ef.GREEN, run(added))

    def test_force_stop_at_the_end_of_the_run_is_not_a_fault(self):
        added = [line(1, "I ActivityManager: Killing %s:%s/u0a77 (adj 0): stop %s due to finished inst"
                      % (MAIN, PKG, PKG)), died(MAIN, PKG)]
        self.assertVerdict(ef.GREEN, run(added))


class Kinds(unittest.TestCase):
    """n-3 and o-2: kind, process and order."""

    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))

    def test_right_kind_is_accepted(self):
        self.assertVerdict(ef.GREEN, run([declare("analyzer", 1, "signal")] + native_crash(ANALYZER, PKG + ":analyzer")))

    def test_wrong_kind_is_red(self):
        for kind in ("crash", "anr", "kill"):
            with self.subTest(kind=kind):
                added = [declare("analyzer", 1, kind)] + native_crash(ANALYZER, PKG + ":analyzer")
                self.assertVerdict(ef.RED, run(added))

    def test_anr_declared_as_a_crash_is_red(self):
        added = [declare("main", 1, "crash"), line(95, "E ActivityManager: ANR in %s" % PKG),
                 line(96, "E ActivityManager: PID: %s" % MAIN)]
        self.assertVerdict(ef.RED, run(added))

    def test_java_crash_declared_as_a_crash_is_green(self):
        added = [declare("main", 1, "crash"), line(95, "E AndroidRuntime: FATAL EXCEPTION: main"),
                 line(96, "E AndroidRuntime: Process: %s, PID: %s" % (PKG, MAIN))]
        self.assertVerdict(ef.GREEN, run(added))

    def test_fault_before_its_declaration_is_red(self):
        # o-2: a declaration made after the fault does not cover it.
        self.assertVerdict(ef.RED, run(native_crash(ANALYZER, PKG + ":analyzer", 0) + [declare("analyzer", 1, n=95)]))

    def test_marker_without_kind_is_not_a_declaration(self):
        added = [line(1, "I EgtKorinE2E: e2e-declared-fault process=analyzer count=1 what=old format")]
        self.assertVerdict(ef.RED, run(added + native_crash(ANALYZER, PKG + ":analyzer", 10)))

    def test_undeclared_self_kill_of_the_analyzer_is_red(self):
        # A death with no ActivityManager kill and no other fault: Process.killProcess, or the analyzer's watchdog.
        self.assertVerdict(ef.RED, run([died(ANALYZER, PKG + ":analyzer", 95)]))

    def test_declared_kill_of_the_analyzer_is_green(self):
        added = [declare("analyzer", 1, "kill"), died(ANALYZER, PKG + ":analyzer", 95)]
        self.assertVerdict(ef.GREEN, run(added))

    def test_declared_kill_that_did_not_happen_is_red(self):
        self.assertVerdict(ef.RED, run([declare("analyzer", 1, "kill")]))

    def test_native_crash_is_not_also_a_kill(self):
        added = [declare("analyzer", 1)] + native_crash(ANALYZER, PKG + ":analyzer") + [
            died(ANALYZER, PKG + ":analyzer", 99)]
        self.assertVerdict(ef.GREEN, run(added))

    def test_low_memory_death_is_not_a_kill_fault(self):
        added = [line(1, "I lowmemorykiller: Kill '%s:analyzer' (%s), uid 99039, oom_score_adj 900" % (PKG, ANALYZER)),
                 died(ANALYZER, PKG + ":analyzer")]
        self.assertVerdict(ef.GREEN, run(added))

    def test_run_ended_by_its_declared_kill_of_main_is_green(self):
        # Task 7, the kill between saving and alerting: «Process crashed», the kill declared before it.
        added = [declare("main", 1, "kill"), died(MAIN, PKG, 95)]
        self.assertVerdict(ef.GREEN, run(added, passed=False, died=True, mode="push"))

    def test_run_ended_by_an_undeclared_kill_of_main_is_red(self):
        self.assertVerdict(ef.RED, run([died(MAIN, PKG, 95)], passed=False, died=True, mode="push"))

    def test_declared_kill_of_main_does_not_excuse_another_fault(self):
        added = [declare("main", 1, "kill"), died(MAIN, PKG, 95)] + native_crash(ANALYZER, PKG + ":analyzer", 96)
        self.assertVerdict(ef.RED, run(added, passed=False, died=True, mode="push"))

    def test_kill_evidence_of_an_earlier_instance_does_not_explain_a_death(self):
        # n-1: the pid was killed by ActivityManager once, then reused by a new analyzer that kills itself.
        added = [line(1, "I ActivityManager: Killing %s:%s:analyzer/u0i39 (adj 0): isolated not needed"
                      % (ANALYZER, PKG)), died(ANALYZER, PKG + ":analyzer", 2),
                 line(3, "I ActivityManager: Start proc %s:%s:analyzer/u0i41 for service %s/.analyzer"
                      % (ANALYZER, PKG, PKG)), died(ANALYZER, PKG + ":analyzer", 95)]
        self.assertVerdict(ef.RED, run(added))



class NamedLines(unittest.TestCase):
    """Director decisions 6 §13 (replaces n-1's «reused pid ⇒ red» pin): a fault line that names its process is
    attributed by the name. The lines are those of push run 48846651633 (API 37.2): the image's UWB HAL
    (`android.hardwar`) crash-looping on pids that had been the analyzer's, and the declared analyzer crash
    (`AnalyzerService`, the last 15 characters of the isolated analyzer's name)."""
    UWB_FATAL = ("F libc    : Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid %s (android.hardwar), "
                 "pid %s (android.hardwar)")
    UWB_DEBUG = ("F DEBUG   : pid: %s, ppid: 1, tid: %s, name: android.hardwar  "
                 ">>> /vendor/bin/hw/android.hardware.uwb-service <<<")
    OWN_FATAL = ("F libc    : Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid 6389 (binder:6379_1), "
                 "pid %s (AnalyzerService)")

    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))

    def test_foreign_name_on_our_old_pid_is_not_ours(self):
        added = [line(1, self.UWB_FATAL % (ANALYZER, ANALYZER)), line(2, self.UWB_DEBUG % (ANALYZER, ANALYZER))]
        self.assertVerdict(ef.GREEN, run(added))

    def test_tombstone_paired_with_a_foreign_crash_on_our_old_pid_is_not_ours(self):
        # Director decisions 6 §18 (replaces review of 27+28 m1's pin for tombstoned's line): tombstoned's line takes
        # the name of its crash's header. The real order (37.2): libc's line, tombstoned's, then debuggerd's header.
        added = [line(1, self.UWB_FATAL % (ANALYZER, ANALYZER)),
                 line(2, "I tombstoned: received crash request for pid %s" % ANALYZER),
                 line(3, self.UWB_DEBUG % (ANALYZER, ANALYZER))]
        self.assertVerdict(ef.GREEN, run(added))

    # Review of 27+28 I1: a name that is no process's own is no name: on our pid, red.
    PLACEHOLDERS = ("<unknown>", "<pre-initialized>", "zygote64", "zygote", "zygote32", "usap64", "usap32",
                    "app_process64", "main", "", " ", "not a name")

    def test_placeholder_name_on_our_pid_is_red(self):
        for pid in (MAIN, ANALYZER):
            for name in self.PLACEHOLDERS:
                added = [line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid %s (x), pid %s (%s)"
                              % (pid, pid, name))]
                self.assertVerdict(ef.RED, run(added))

    def test_placeholder_name_with_a_tombstone_on_our_pid_is_red(self):
        added = [line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid %s (x), pid %s (<unknown>)"
                      % (ANALYZER, ANALYZER)),
                 line(2, "I tombstoned: received crash request for pid %s" % ANALYZER)]
        self.assertVerdict(ef.RED, run(added))

    def test_debuggerd_placeholder_cmdline_on_our_pid_is_red(self):
        for cmd in ("<unknown>", "zygote64", "usap64", "/system/bin/app_process64", ""):
            added = [line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid %s (x), pid %s (<unknown>)"
                          % (MAIN, MAIN)),
                     line(2, "F DEBUG   : pid: %s, tid: %s, name: x  >>> %s <<<" % (MAIN, MAIN, cmd))]
            self.assertVerdict(ef.RED, run(added))
            self.assertVerdict(ef.RED, run([added[1]]))

    def test_zygote_name_on_our_pid_is_red(self):
        added = [line(1, "F libc    : Fatal signal 6 (SIGABRT), code -1 in tid %s (main), pid %s (zygote64)"
                      % (MAIN, MAIN))]
        self.assertVerdict(ef.RED, run(added))

    def test_placeholder_on_a_pid_never_ours_is_not_ours(self):
        added = [line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid 777 (x), pid 777 (<unknown>)"),
                 line(2, "F DEBUG   : pid: 777, tid: 777, name: x  >>> <unknown> <<<")]
        self.assertVerdict(ef.GREEN, run(added))

    def test_placeholders_are_not_readable(self):
        p = ef.Patterns(PKG)
        names = ef.own_names(p, {})
        for name in self.PLACEHOLDERS:
            self.assertIsNone(ef.owner(p, name, names), name)
        for name in ("android.hardwar", "AnalyzerService", "/vendor/bin/hw/android.hardware.uwb-service", PKG):
            self.assertTrue(ef.readable(name), name)

    def test_our_name_labels_the_line_whatever_the_pid_was(self):
        # Review of 27+28 m2: main's name on the analyzer's pid is main's crash, not the analyzer's declared one.
        main_line = line(1, "F libc    : Fatal signal 6 (SIGABRT), code -1 in tid %s (x), pid %s (%s)"
                         % (ANALYZER, ANALYZER, PKG[-15:]))
        verdict, report = run([declare("analyzer", 1, n=0), main_line])
        self.assertEqual(ef.RED, verdict, "\n".join(report))
        self.assertIn("process main: signal fault undeclared (pid %s)" % ANALYZER, "\n".join(report))
        self.assertVerdict(ef.GREEN, run([declare("main", 1, n=0), main_line]))
        cmd_line = line(1, "F DEBUG   : pid: %s, tid: %s, name: x  >>> %s <<<" % (ANALYZER, ANALYZER, PKG))
        self.assertVerdict(ef.GREEN, run([declare("main", 1, n=0), cmd_line]))

    def test_our_name_on_an_unknown_pid_is_red(self):
        verdict, report = run([line(1, self.OWN_FATAL % "6379")])
        self.assertEqual(ef.RED, verdict, "\n".join(report))
        self.assertIn("process analyzer: signal fault undeclared (pid 6379)", "\n".join(report))

    def test_our_cut_names_from_real_lines(self):
        p = ef.Patterns(PKG)
        names = ef.own_names(p, {})
        for name in ("AnalyzerService", "egtkorin:analyzer", PKG + ":analyzer", PKG, PKG[-15:]):
            self.assertEqual(ef.OURS, ef.owner(p, name, names), name)
        self.assertEqual(ef.FOREIGN, ef.owner(p, "android.hardwar", names))
        self.assertEqual(ef.FOREIGN, ef.owner(p, TARGET[-15:], names))
        # A head cut the e2e target shares, or a short tail, cannot be told apart: the pid decides.
        self.assertIsNone(ef.owner(p, PKG[:15], names))
        self.assertIsNone(ef.owner(p, "korin", names))
        self.assertIsNone(ef.owner(p, "", names))

    def test_declared_crash_by_our_name_on_an_unknown_pid_is_green(self):
        self.assertVerdict(ef.GREEN, run([declare("analyzer", 1, n=0), line(1, self.OWN_FATAL % "6379")]))

    def test_no_name_on_our_pid_is_red(self):
        self.assertVerdict(ef.RED, run([line(1, "I tombstoned: received crash request for pid %s" % ANALYZER)]))

    def test_unreadable_name_on_our_pid_is_red(self):
        added = [line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid %s (x), pid %s ()" % (ANALYZER, ANALYZER))]
        self.assertVerdict(ef.RED, run(added))

    def test_head_cut_on_our_pid_keeps_the_pid_rule(self):
        added = [line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid %s (x), pid %s (%s)"
                      % (MAIN, MAIN, PKG[:15]))]
        self.assertVerdict(ef.RED, run(added))
        added = [line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid 5001 (x), pid 5001 (%s)" % PKG[:15])]
        self.assertVerdict(ef.GREEN, run(added))

    def test_tombstone_with_our_cmdline_is_red(self):
        added = [line(1, "F DEBUG   : pid: 7777, tid: 7777, name: Binder:7777_2  >>> %s:analyzer <<<" % PKG)]
        self.assertVerdict(ef.RED, run(added))

    def test_tombstone_with_a_foreign_cmdline_is_not_ours(self):
        self.assertVerdict(ef.GREEN, run([line(1, self.UWB_DEBUG % (MAIN, MAIN))]))

    def test_nameless_line_with_both_names_on_the_pid_is_red(self):
        added = [line(1, self.UWB_FATAL % (ANALYZER, ANALYZER)),
                 line(2, "F DEBUG   : pid: %s, tid: %s, name: x  >>> %s:analyzer <<<" % (ANALYZER, ANALYZER, PKG))]
        self.assertVerdict(ef.RED, run(added))


class TombstonedPairing(unittest.TestCase):
    """Director decisions 6 §18: tombstoned's «received crash request for pid N» is attributed by debuggerd's header of
    the same crash, which comes after it (Task 29 review m1), N being that crash's pid or one of its thread ids; with no
    such header it keeps the pid rule. The lines are those of run 48910483970 (API 34 and 37.2), with this file's pids."""
    TOMB = "I tombstoned: received crash request for pid %s"
    # 37.2: the image's UWB HAL, its pid one that had been ours; tombstoned first, debuggerd's header 11 ms later.
    UWB_DEBUG = NamedLines.UWB_DEBUG
    # 34: the declared analyzer crash; tombstoned names a binder thread of the analyzer (here: main's old pid).
    AN_FATAL = ("F libc    : Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid %s (binder:%s_2), "
                "pid %s (AnalyzerService)")
    AN_DEBUG = ("F DEBUG   : pid: %s, tid: %s, name: binder:%s_2  >>> " + PKG + ":analyzer:" + PKG
                + ".analyzer.FileAnalyzerService <<<")

    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))
        return "\n".join(report)

    def test_a_uwb_crash_on_a_pid_that_was_ours_is_not_ours(self):
        for pid in (ANALYZER, MAIN):
            with self.subTest(pid=pid):
                # The 37.2 shape: tombstoned's line before debuggerd's header, and with libc's line too.
                self.assertVerdict(ef.GREEN, run([line(1, self.TOMB % pid), line(2, self.UWB_DEBUG % (pid, pid))]))
                self.assertVerdict(ef.GREEN, run([line(0, NamedLines.UWB_FATAL % (pid, pid)), line(1, self.TOMB % pid),
                                                  line(2, self.UWB_DEBUG % (pid, pid))]))

    def test_declared_analyzer_crash_whose_tombstone_names_a_tid_is_counted_once(self):
        # The 34 shape: the analyzer (pid 6000) aborts on its binder thread, whose id was main's pid; declared once.
        crash, tid = "6000", MAIN
        added = [declare("analyzer", 1, n=0),
                 line(1, "I ActivityManager: Start proc %s:%s:analyzer:%s.analyzer.FileAnalyzerService/u0i78 for s"
                      % (crash, PKG, PKG)),
                 line(2, self.AN_FATAL % (tid, crash, crash)), line(3, self.TOMB % tid),
                 line(4, self.AN_DEBUG % (crash, tid, crash))]
        report = self.assertVerdict(ef.GREEN, run(added))
        self.assertIn("declared faults found as declared", report)
        self.assertNotIn("process main", report)
        # One fault: a second declared one would be missing.
        self.assertVerdict(ef.RED, run([declare("analyzer", 2, n=0)] + added[1:]))
        # And it is the analyzer's, not main's.
        self.assertVerdict(ef.RED, run([declare("main", 1, n=0)] + added[1:]))

    def test_undeclared_crash_of_ours_with_its_headers_is_red(self):
        crash, tid = "6000", "6011"
        for headers in ([2, 3, 4], [3, 4], [2, 3]):
            with self.subTest(headers=headers):
                lines = {2: line(2, self.AN_FATAL % (tid, crash, crash)), 3: line(3, self.TOMB % tid),
                         4: line(4, self.AN_DEBUG % (crash, tid, crash))}
                report = self.assertVerdict(ef.RED, run([lines[k] for k in headers]))
                self.assertIn("process analyzer: signal fault undeclared (pid %s)" % crash, report)
        # Only the tombstone line of the crash reaches the window with its header: still ours.
        main_header = line(4, "F DEBUG   : pid: 6100, tid: 6101, name: x  >>> %s <<<" % PKG)
        report = self.assertVerdict(ef.RED, run([line(3, self.TOMB % "6101"), main_header]))
        self.assertIn("process main: signal fault undeclared (pid 6100)", report)

    def test_unpaired_tombstone_on_our_pid_is_red(self):
        for pid in (MAIN, ANALYZER):
            with self.subTest(pid=pid):
                self.assertVerdict(ef.RED, run([line(1, self.TOMB % pid)]))
                # Another crash nearby, on other numbers, does not pair.
                self.assertVerdict(ef.RED, run([line(1, self.TOMB % pid), line(2, self.UWB_DEBUG % ("777", "777"))]))
                # A header of the same number too far away is another crash.
                far = [line(1, self.TOMB % pid)] + [line(2, "I filler: x")] * ef.PAIR_LINES + [
                    line(3, self.UWB_DEBUG % (pid, pid))]
                self.assertVerdict(ef.RED, run(far))

    def test_a_header_before_the_tombstone_line_is_another_crash(self):
        # Task 29 review m1: a foreign crash on number N, then tombstoned's line for N, N now a thread of ours, and our
        # own headers lost. debuggerd writes its header after tombstoned's line, so the earlier header is not this
        # crash: the pid rule decides, red.
        for pid in (MAIN, ANALYZER):
            with self.subTest(pid=pid):
                before = [line(1, NamedLines.UWB_FATAL % (pid, pid)), line(2, self.UWB_DEBUG % (pid, pid)),
                          line(3, self.TOMB % pid)]
                self.assertVerdict(ef.RED, run(before))
                # libc's line alone (it comes before tombstoned's) does not pair either.
                self.assertVerdict(ef.RED, run([line(1, NamedLines.UWB_FATAL % (pid, pid)), line(2, self.TOMB % pid)]))
                # The same lines with the header after tombstoned's line: the 37.2 shape, not ours.
                self.assertVerdict(ef.GREEN, run([before[0], before[2], before[1]]))
        # Our own crash with its header before the line: the header is still ours by its own name, red.
        report = self.assertVerdict(ef.RED, run([line(1, self.AN_DEBUG % ("7000", "7001", "7000")),
                                                 line(2, self.TOMB % "7001")]))
        self.assertIn("process analyzer: signal fault undeclared (pid 7000)", report)

    def test_tombstone_paired_with_an_unreadable_header_keeps_the_pid_rule(self):
        unreadable = line(2, "F DEBUG   : pid: %s, tid: %s, name: x  >>> <unknown> <<<" % (ANALYZER, ANALYZER))
        self.assertVerdict(ef.RED, run([line(1, self.TOMB % ANALYZER), unreadable]))
        # A foreign header and an unreadable one for the same number: not all foreign, so the pid rule.
        self.assertVerdict(ef.RED, run([line(1, self.TOMB % ANALYZER), unreadable,
                                        line(3, self.UWB_DEBUG % (ANALYZER, ANALYZER))]))

    def test_tombstone_paired_with_our_header_on_an_unknown_pid_is_red(self):
        report = self.assertVerdict(ef.RED, run([line(1, self.TOMB % "7001"),
                                                 line(2, self.AN_DEBUG % ("7000", "7001", "7000"))]))
        self.assertIn("process analyzer: signal fault undeclared (pid 7000)", report)


class KillReasons(unittest.TestCase):
    """Task 7 review m5 (director decisions 6 §14): only a listed ActivityManager reason explains a death."""

    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))
        return report

    def am(self, pid, proc, reason):
        return line(1, "I ActivityManager: Killing %s:%s/u0i39 (adj 0): %s" % (pid, proc, reason))

    def test_excessive_cpu_kill_of_the_analyzer_is_red(self):
        report = self.assertVerdict(ef.RED, run([self.am(ANALYZER, PKG + ":analyzer", "excessive cpu 10230 during "
                                                         "300087 dur=1234 limit=2"), died(ANALYZER, PKG + ":analyzer")]))
        self.assertIn("process analyzer: kill fault undeclared (pid %s)" % ANALYZER, "\n".join(report))
        self.assertIn("excessive cpu", "\n".join(report))

    def test_excessive_cpu_event_kill_is_red(self):
        added = [line(1, "I am_kill : [0,%s,%s:analyzer,0,excessive cpu 10230 during 300087]" % (ANALYZER, PKG)),
                 died(ANALYZER, PKG + ":analyzer")]
        self.assertVerdict(ef.RED, run(added))

    def test_unknown_reason_is_red(self):
        self.assertVerdict(ef.RED, run([self.am(MAIN, PKG, "made up reason"), died(MAIN, PKG)]))

    def test_listed_reasons_explain_a_death(self):
        for reason in ("isolated not needed", "stop %s" % PKG, "stop %s due to finished inst" % PKG,
                       "stop %s due to from pid 1234" % PKG, "remove task", "permissions revoked", "empty #17",
                       "cached #3", "trim empty", "too many cached", "low memory", "lmk"):
            self.assertVerdict(ef.GREEN, run([self.am(MAIN, PKG, reason), died(MAIN, PKG)]))
            event = line(1, "I am_kill : [0,%s,%s,900,%s]" % (MAIN, PKG, reason))
            self.assertVerdict(ef.GREEN, run([event, died(MAIN, PKG)]))

    def test_stop_of_another_package_does_not_explain_a_death(self):
        self.assertVerdict(ef.RED, run([self.am(MAIN, PKG, "stop %s" % TARGET), died(MAIN, PKG)]))


class Reboot(unittest.TestCase):
    """Review of 27+28 m3: after the job's reboot mark the pid map holds only the processes started after it."""

    def stream(self, d, lines):
        path = Path(d, "stream")
        path.write_text("\n".join(lines) + "\n")
        return path

    def classify(self, path, start=0):
        with redirect_stdout(io.StringIO()):
            return ef.main(["classify", "--package", PKG, "--mode", "push", "--stream", str(path), "--start",
                            str(start), "--end", str(path.stat().st_size), "--passed", "1", "--died", "0"])

    def test_nameless_line_of_a_pid_ours_before_the_reboot_is_not_ours(self):
        tomb = line(1, "I tombstoned: received crash request for pid %s" % ANALYZER)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(ef.GREEN, self.classify(self.stream(d, STARTS + [ef.REBOOT_MARK, tomb])))
            self.assertEqual(ef.RED, self.classify(self.stream(d, STARTS + [tomb])))

    def test_lines_before_the_mark_keep_the_map_of_their_boot(self):
        tomb = line(1, "I tombstoned: received crash request for pid %s" % ANALYZER)
        with tempfile.TemporaryDirectory() as d:
            head = "\n".join(STARTS) + "\n"
            path = self.stream(d, STARTS + [tomb, ef.REBOOT_MARK])
            self.assertEqual(ef.RED, self.classify(path, len(head.encode())))

    def test_a_start_after_the_reboot_maps_again(self):
        tomb = line(1, "I tombstoned: received crash request for pid %s" % MAIN)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(ef.RED, self.classify(self.stream(d, STARTS + [ef.REBOOT_MARK, STARTS[0], tomb])))


class Deaths(unittest.TestCase):
    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))

    def test_lmkd_kill_of_main_is_killed(self):
        self.assertVerdict(ef.KILLED, run([LMKD_MAIN, DIED_TOP], passed=False, died=True))

    def test_am_low_memory_kill_of_main_is_killed(self):
        added = [line(1, "I ActivityManager: Killing %s:%s/u0a77 (adj 0): low memory" % (MAIN, PKG))]
        self.assertVerdict(ef.KILLED, run(added, passed=False, died=True))

    def test_am_kill_event_with_lmk_reason_is_killed(self):
        added = [line(1, "I am_kill : [0,%s,%s,0,lmk]" % (MAIN, PKG))]
        self.assertVerdict(ef.KILLED, run(added, passed=False, died=True))

    def test_kernel_kill_of_a_main_pid_is_killed(self):
        kernel = (["[  10.0] boot"], ["[  10.0] boot",
                                       "[ 900.1] lowmemorykiller: Killing 'gt17baa.egtkorin' (%s), adj 0," % MAIN])
        self.assertVerdict(ef.KILLED, run([DIED_TOP], passed=False, died=True, kernel=kernel))

    def test_death_without_evidence_is_red(self):
        # The 37.2 death of round 2: only «has died: fg TOP».
        self.assertVerdict(ef.RED, run([DIED_TOP], passed=False, died=True))

    def test_lmkd_kill_of_the_analyzer_does_not_explain_main(self):
        # Review 2 m-h.
        added = [line(1, "I lowmemorykiller: Kill '%s:analyzer' (%s), uid 99039, oom_score_adj 0" % (PKG, ANALYZER)),
                 DIED_TOP]
        self.assertVerdict(ef.RED, run(added, passed=False, died=True))

    def test_kernel_kill_of_another_pid_is_red(self):
        kernel = ((), ["[ 900.1] lowmemorykiller: Killing 'com.android.nfc' (777), adj 0,"])
        self.assertVerdict(ef.RED, run([DIED_TOP], passed=False, died=True, kernel=kernel))

    def test_without_the_kernel_log_every_death_is_red(self):
        self.assertVerdict(ef.RED, run([LMKD_MAIN, DIED_TOP], passed=False, died=True, kernel=None))

    def test_a_kill_with_a_fault_is_red(self):
        added = [LMKD_MAIN, line(2, "E AndroidRuntime: Process: %s, PID: %s" % (PKG, MAIN))]
        self.assertVerdict(ef.RED, run(added, passed=False, died=True))

    def test_push_never_says_killed(self):
        self.assertVerdict(ef.RED, run([LMKD_MAIN, DIED_TOP], passed=False, died=True, mode="push"))

    def test_failed_without_death_is_red(self):
        self.assertVerdict(ef.RED, run([LMKD_MAIN], passed=False, died=False))


class IsolatedName(unittest.TestCase):
    """The name Android 14+ gives the isolated `:analyzer` (push run 48739766636, API 34, 37.0 and 37.2):
    `<package>:analyzer:<service class>`, in ActivityManager's start, kill and death lines and in debuggerd's.
    Before Task 7's follow-up the classifier read none of them: a crash of the real analyzer went unseen."""
    NAME = PKG + ":analyzer:" + PKG + ".analyzer.FileAnalyzerService"
    PID = "5430"

    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))

    def start(self, n=0):
        return line(n, "I ActivityManager: Start proc %s:%s/u0i6 for service {%s/%s.analyzer.FileAnalyzerService}"
                    % (self.PID, self.NAME, PKG, PKG))

    def test_real_name_is_labelled_analyzer(self):
        self.assertEqual("analyzer", ef.Patterns(PKG).label(self.NAME))
        self.assertEqual("analyzer", ef.Patterns(PKG).label(PKG + ":analyzer"))
        self.assertEqual("main", ef.Patterns(PKG).label(PKG))

    def test_undeclared_crash_of_the_real_analyzer_is_red(self):
        verdict, report = run([self.start()] + native_crash(self.PID, self.NAME, 10))
        self.assertEqual(ef.RED, verdict, "\n".join(report))
        self.assertIn("process analyzer: signal fault undeclared", "\n".join(report))

    def test_declared_crash_of_the_real_analyzer_is_green(self):
        added = [self.start(), declare("analyzer", 1, n=5)] + native_crash(self.PID, self.NAME, 10)
        added.append(line(20, "I ActivityManager: Process %s (pid %s) has died: vis BTOP" % (self.NAME, self.PID)))
        self.assertVerdict(ef.GREEN, run(added))

    def test_unbind_kill_of_the_real_analyzer_is_not_a_fault(self):
        added = [self.start(),
                 line(10, "I ActivityManager: Killing %s:%s/u0a192i6 (adj 0): isolated not needed"
                      % (self.PID, self.NAME)),
                 died(self.PID, self.NAME, 11)]
        self.assertVerdict(ef.GREEN, run(added))

    def test_undeclared_self_kill_of_the_real_analyzer_is_red(self):
        self.assertVerdict(ef.RED, run([self.start(), died(self.PID, self.NAME, 95)]))

    def test_declared_self_kill_of_the_real_analyzer_is_green(self):
        added = [self.start(), declare("analyzer", 1, "kill", 5), died(self.PID, self.NAME, 95)]
        self.assertVerdict(ef.GREEN, run(added))

    def test_event_log_names_of_the_real_analyzer(self):
        added = [line(1, "I am_kill : [0,%s,%s,0,isolated not needed]" % (self.PID, self.NAME)),
                 line(2, "I am_proc_died: [0,%s,%s,0,19]" % (self.PID, self.NAME))]
        self.assertVerdict(ef.GREEN, run(added))
        self.assertVerdict(ef.RED, run([line(2, "I am_proc_died: [0,%s,%s,0,19]" % (self.PID, self.NAME))]))


class ScanProcess(unittest.TestCase):
    """The live camera capture runs in its own `<package>:scan` process (Plan 5c Task 21b, amendment 71): not isolated,
    so Android names it `<package>:scan`, and its faults are the app's own, labelled `scan`."""
    NAME = PKG + ":scan"
    PID = "5520"

    def assertVerdict(self, want, result):
        verdict, report = result
        self.assertEqual(want, verdict, "\n".join(report))

    def start(self, n=0):
        return line(n, "I ActivityManager: Start proc %s:%s/u0a77 for next-top-activity {%s/%s.scan.zxing."
                    "ScanCaptureActivity}" % (self.PID, self.NAME, PKG, PKG))

    def test_scan_process_faults_are_labelled_scan(self):
        self.assertEqual("scan", ef.Patterns(PKG).label(self.NAME))
        self.assertIn(self.NAME, ef.own_names(ef.Patterns(PKG), {}))
        verdict, report = run([self.start()] + native_crash(self.PID, self.NAME, 10))
        self.assertEqual(ef.RED, verdict, "\n".join(report))
        self.assertIn("process scan: signal fault undeclared", "\n".join(report))
        # Its cut name, with no start line on record, is still ours (red whatever the pid).
        verdict, report = run([line(1, "F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid 6400 (x), pid 6400 (%s)"
                                    % self.NAME[-15:])])
        self.assertEqual(ef.RED, verdict, "\n".join(report))
        self.assertIn("process scan: signal fault undeclared", "\n".join(report))

    def test_declared_kill_of_the_scan_process_is_green(self):
        added = [self.start(), declare("scan", 1, "kill", 5), died(self.PID, self.NAME, 95)]
        self.assertVerdict(ef.GREEN, run(added))
        self.assertVerdict(ef.RED, run([self.start(), died(self.PID, self.NAME, 95)]))

    def test_scan_fault_is_not_the_analyzers(self):
        added = [self.start(), declare("analyzer", 1, n=5)] + native_crash(self.PID, self.NAME, 10)
        self.assertVerdict(ef.RED, run(added))


class Buffers(unittest.TestCase):
    API_26 = ("main: ring buffer is 16Mb (2Mb consumed), max entry is 5120b, max payload is 4068b\n"
              "system: ring buffer is 16Mb (1Mb consumed), max entry is 5120b, max payload is 4068b\n")
    API_37 = ("crash: ring buffer is 16 MiB (12 KiB consumed, 3 KiB readable), max entry is 5120 B, "
              "max payload is 4068 B\n"
              "events: ring buffer is 256 KiB (200 KiB consumed), max entry is 5120 B, max payload is 4068 B\n")

    def test_sizes_of_both_formats(self):
        sizes = ef.buffer_sizes(self.API_26 + self.API_37)
        self.assertEqual({"main": 16 << 20, "system": 16 << 20, "crash": 16 << 20, "events": 256 << 10}, sizes)

    def test_cli_short_and_missing_buffers_fail(self):
        for text, names, want in ((self.API_26, "main,system", 0), (self.API_37, "crash,events", 1),
                                  (self.API_26, "main,crash", 1)):
            sys.stdin = io.StringIO(text)
            try:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(want, ef.main(["buffers", "--want-bytes", str(16 << 20), "--names", names]))
            finally:
                sys.stdin = sys.__stdin__


class Stream(unittest.TestCase):
    """n-2 and o-3: windows over one streamed log; the lines between two steps belong to the next window."""

    def test_windows_follow_each_other_and_keep_a_partial_line(self):
        with tempfile.TemporaryDirectory() as d:
            path, end = Path(d, "stream"), Path(d, "end")
            first = "\n".join(OLD + STARTS) + "\n"
            crash = line(1, "E AndroidRuntime: Process: %s, PID: %s" % (PKG, MAIN))
            path.write_bytes(first.encode() + crash[:20].encode())
            size = path.stat().st_size
            base = ["classify", "--package", PKG, "--mode", "push", "--stream", str(path), "--passed", "1",
                    "--died", "0", "--end-out", str(end)]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(ef.GREEN, ef.main(base + ["--start", "0", "--end", str(size)]))
            cut = int(end.read_text())
            self.assertEqual(len(first.encode()), cut)
            # The crash completes later, between two steps: the next window reads it.
            path.write_bytes(first.encode() + crash.encode() + b"\n")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(ef.RED, ef.main(base + ["--start", str(cut), "--end", str(path.stat().st_size)]))
            self.assertIn("log window: bytes %d.." % cut, out.getvalue())

    def test_pids_come_from_the_whole_stream(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "stream")
            head = ("\n".join(STARTS) + "\n").encode()
            tomb = line(1, "I tombstoned: received crash request for pid %s" % ANALYZER) + "\n"
            path.write_bytes(head + tomb.encode())
            args = ["classify", "--package", PKG, "--mode", "push", "--stream", str(path), "--start", str(len(head)),
                    "--end", str(path.stat().st_size), "--passed", "1", "--died", "0"]
            with redirect_stdout(io.StringIO()):
                self.assertEqual(ef.RED, ef.main(args))

    def test_snapshots_and_stream_together_are_a_usage_error(self):
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            from contextlib import redirect_stderr
            with redirect_stderr(io.StringIO()):
                ef.main(["classify", "--package", PKG, "--mode", "push", "--stream", "x", "--before", "y",
                         "--start", "0", "--end", "0", "--passed", "1", "--died", "0"])


class CostWarning(unittest.TestCase):
    """Director decisions 6 §17: warn only above 10 s in a step, or above 10 % of a step longer than 60 s."""

    def test_rule(self):
        for check, step, want in (
                (5_700, 1_000, False),       # 570 % of a short step: a few fixed seconds, accepted
                (10_000, 1_000, False),      # exactly 10 s is not more than 10 s
                (10_001, 1_000, True),       # more than 10 s in a short step
                (10_001, 600_000, True),     # more than 10 s in a long step
                (6_000, 60_000, False),      # a step of exactly 60 s is not longer than 60 s
                (9_000, 61_000, True),       # 14.8 % of a step over 60 s
                (6_100, 61_000, False),      # exactly 10 % of it: not more
                (6_101, 61_000, True),
                (9_999, 100_000, False),     # 10 % of 100 s is 10 s: under both limits
                (9_000, 0, False)):
            self.assertEqual(want, ef.cost_warns(check, step), (check, step))

    def test_cli(self):
        for check, step, want in ((5_700, 1_000, "ok"), (10_001, 1_000, "warn"), (9_000, 61_000, "warn")):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(0, ef.main(["cost", "--check-ms", str(check), "--step-ms", str(step)]))
            self.assertEqual(want + "\n", out.getvalue())


class Cli(unittest.TestCase):
    def test_exit_status_and_kernel_arguments(self):
        with tempfile.TemporaryDirectory() as d:
            files = {}
            for name, lines in (("before", OLD), ("after", OLD + STARTS + [LMKD_MAIN, DIED_TOP]),
                                ("kb", []), ("ka", [])):
                files[name] = Path(d, name)
                files[name].write_text("\n".join(lines) + "\n", encoding="utf-8")
            base = ["classify", "--package", PKG, "--before", str(files["before"]), "--after", str(files["after"]),
                    "--passed", "0", "--died", "1"]
            kernel = ["--kernel-before", str(files["kb"]), "--kernel-after", str(files["ka"])]
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(ef.KILLED, ef.main(base + ["--mode", "stress"] + kernel))
                self.assertEqual(ef.RED, ef.main(base + ["--mode", "stress"]))
                self.assertEqual(ef.RED, ef.main(base + ["--mode", "push"]))
            self.assertIn("e2e faults verdict: killed", out.getvalue())
            self.assertIn("kernel log cannot be read", out.getvalue())


if __name__ == "__main__":
    unittest.main()
