// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The app queue in two steps (Plan 5b Task 6, spec §5.2 points 1-2, §5.11): the hash verdict is stored and alerted
 * first (HASHED), then the tracker step writes only the trackers and the status, with one budget for the whole app.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerTwoStepTest : AppScannerFixture() {
    private fun knownApp(name: String = "a") {
        apps.install(appFacts(name))
        engine.malware += hashOf("/data/app/$name/base.apk")
    }

    @Test
    fun hash_row_written_before_tracker_phase() =
        runTest {
            knownApp()
            answer = policyAnswer()
            val inStep2 = CompletableDeferred<Unit>()
            val finish = CompletableDeferred<Unit>()
            trackerStep.beforeAnalyze = {
                inStep2.complete(Unit)
                finish.await()
            }
            val s = scanner(this)

            val job = launch { s.scanPackages(listOf("a")) }
            inStep2.await()

            // The analyzer is still working: the verdict is already stored, alerted and marked.
            val stored = results.rows.getValue("a")
            assertEquals(ScanStatus.HASHED to AppVerdict.KNOWN_MALWARE, stored.status to stored.verdict)
            assertEquals("KNOWN_MALWARE", stored.alertedKind)
            assertEquals(listOf("a"), alerts.map { it.current.packageName })
            assertEquals(listOf("upsert a", "mark a KNOWN_MALWARE"), results.writes)

            finish.complete(Unit)
            job.join()
            val done = results.rows.getValue("a")
            assertEquals(ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE, done.status to done.verdict)
            assertEquals("step 2 told the sink nothing", 1, alerts.size)
            assertEquals("KNOWN_MALWARE", done.alertedKind)
        }

    @Test
    fun known_verdict_with_whole_trackers_is_complete() =
        runTest {
            knownApp()
            trackerStep.outcome = { TrackerOutcome.Done(listOf("ads"), emptyList()) }

            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertEquals(listOf("ads"), r.trackers)
        }

    @Test
    fun analyzer_death_keeps_known_verdict_partial_not_failed() =
        runTest {
            knownApp()
            answer = policyAnswer()
            trackerStep.outcome = { TrackerOutcome.Failed(TrackerIssue.ANALYZER_DIED) }

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertNull("a dead analyzer is no failure of the hash step", r.failure)
            assertEquals(listOf(TrackerIssue.ANALYZER_DIED), r.trackerIssues)
            assertEquals(emptyList<String>(), r.trackers)
            assertEquals("KNOWN_MALWARE", r.alertedKind)
            assertEquals(1, alerts.size)
        }

    @Test
    fun file_changed_between_the_steps_keeps_the_known_verdict_and_its_mark() =
        runTest {
            knownApp()
            answer = policyAnswer()
            trackerStep.outcome = { TrackerOutcome.Failed(TrackerIssue.UNREADABLE) }

            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertEquals(listOf(TrackerIssue.UNREADABLE), r.trackerIssues)
            assertNull("a TOCTOU mismatch is no failure of the hash step", r.failure)
            assertEquals("KNOWN_MALWARE", r.alertedKind)
            assertEquals(1, alerts.size)
        }

    @Test
    fun analyzer_timeout_is_partial_with_issue() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            trackerStep.outcome = { TrackerOutcome.Failed(TrackerIssue.ANALYZER_TIMEOUT) }

            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.HIGH, r.status to r.verdict)
            assertEquals(listOf(TrackerIssue.ANALYZER_TIMEOUT), r.trackerIssues)
            assertEquals(listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS"), r.reasons)
        }

    @Test
    fun invalid_reply_is_partial_and_never_changes_the_verdict() =
        runTest {
            apps.install(appFacts("a"))
            trackerStep.outcome = { TrackerOutcome.Failed(TrackerIssue.INVALID_REPLY) }

            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.LOW, r.status to r.verdict)
            assertEquals(listOf(TrackerIssue.INVALID_REPLY), r.trackerIssues)
        }

    @Test
    fun analyzer_unavailable_leaves_the_row_hashed_for_a_later_pass() =
        runTest {
            apps.install(appFacts("a"))
            trackerStep.outcome = { TrackerOutcome.Failed(TrackerIssue.ANALYZER_UNAVAILABLE) }
            val s = scanner(this)

            assertEquals("step 1's row was written", 1, s.scanPackages(listOf("a")))
            assertEquals(ScanStatus.HASHED, results.rows.getValue("a").status)
            assertEquals("not marked as not analysable", emptyList<String>(), results.rows.getValue("a").trackerIssues)

            trackerStep.outcome = { TrackerOutcome.Done(listOf("ads"), emptyList()) }
            assertEquals(1, s.reconcile())

            assertEquals("step 1 ran once", 1, engine.scans.size)
            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("a").status)
            assertEquals(listOf("ads"), results.rows.getValue("a").trackers)
        }

    @Test
    fun hashed_row_resumes_tracker_step_only() =
        runTest {
            apps.install(appFacts("a"))
            apps.install(appFacts("b"))
            // The process died between the steps: both rows are HASHED, with their verdict and mark.
            store(row("a", status = ScanStatus.HASHED).copy(alertedKind = null))
            store(row("b", status = ScanStatus.HASHED, verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList()))
            trackerStep.outcome = { TrackerOutcome.Done(listOf("ads"), emptyList()) }
            val s = scanner(this)

            assertEquals(1, s.scanPackages(listOf("a")))
            assertEquals(1, s.reconcile())

            assertEquals("no hash call", 0, engine.scans.size)
            assertEquals(listOf(listOf("/data/app/a/base.apk"), listOf("/data/app/b/base.apk")), trackerStep.analyzed)
            assertEquals(ScanStatus.COMPLETE to AppVerdict.LOW, statusAndVerdict("a"))
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("b").verdict)
            assertEquals(listOf("ads"), results.rows.getValue("b").trackers)
            assertEquals("only the tracker columns", listOf("trackers a", "trackers b"), results.writes)
            assertTrue("no alert is told again", alerts.isEmpty())
        }

    @Test
    fun hashed_row_of_an_older_list_is_rematched_then_resumed() =
        runTest {
            apps.install(appFacts("a"))
            store(row("a", status = ScanStatus.HASHED, hashesListAt = 50))
            engine.malware += hashOf("/data/app/a/base.apk")

            assertEquals(1, scanner(this).reconcile())

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertEquals(100L, r.hashesListAtUnix)
            assertEquals(0, engine.scans.size)
            assertEquals(1, trackerStep.analyzed.size)
        }

    @Test
    fun legacy_pending_row_is_analysed_again_and_ends_complete() =
        runTest {
            // [S2] A row of Plan 5b Task 2: unchanged and PARTIAL, waiting for trackers that nothing brings.
            apps.install(appFacts("a"))
            store(row("a", status = ScanStatus.PARTIAL).copy(trackerIssues = listOf("pending")))
            trackerStep.outcome = { TrackerOutcome.Done(listOf("ads"), emptyList()) }

            assertEquals(1, scanner(this).reconcile())

            assertEquals("hashed again", listOf(listOf("/data/app/a/base.apk")), engine.scans)
            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.COMPLETE, r.status)
            assertEquals(listOf("ads"), r.trackers)
            assertEquals(emptyList<String>(), r.trackerIssues)
        }

    @Test
    fun app_budget_is_shared_by_all_chunks() =
        runTest {
            val paths = List(256) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.onScan = { elapsedMs += 10_000 }

            scanner(this).scanPackages(listOf("big"))

            assertEquals(listOf(90_000L, 80_000L, 70_000L, 60_000L), engine.budgets)
            assertEquals("step 2 gets what is left", listOf(50_000L), trackerStep.remainingAtAnalyze)
            assertTrue("90 s for the whole app", elapsedMs + trackerStep.remainingAtAnalyze.single() <= 90_000L)
            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("big").status)
        }

    @Test
    fun app_changed_while_read_carries_what_is_left_not_a_second_budget() =
        runTest {
            apps.install(appFacts("a"))
            engine.callErrors[0] = KorinException("read failed")
            engine.onScan = {
                elapsedMs += 30_000
                // Replaced during the first read: the facts read again differ, so it is scanned once more.
                if (engine.scans.size == 1) apps.install(appFacts("a", version = 2))
            }

            scanner(this).scanPackages(listOf("a"))

            assertEquals("one clock for the app: the retry gets what is left", listOf(90_000L, 60_000L), engine.budgets)
            assertEquals(listOf(30_000L), trackerStep.remainingAtAnalyze)
            assertEquals(2L, results.rows.getValue("a").versionCode)
        }

    @Test
    fun exhausted_budget_records_time_limit_without_native_call() =
        runTest {
            val paths = List(128) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.malware += hashOf(paths.first())
            engine.onScan = { elapsedMs += 90_000 }

            scanner(this).scanPackages(listOf("big"))

            assertEquals("the second call had no time: not made [S4]", listOf(paths.take(64)), engine.scans)
            assertTrue(engine.budgets.all { it > 0 })
            val r = results.rows.getValue("big")
            assertEquals(128, r.files.size)
            assertTrue(r.files.drop(64).all { it.sha256 == null && it.issue == "time_limit" })
            assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertEquals(ScanFailure.TIME_LIMIT, r.failure)
            assertEquals("step 2 is left nothing", listOf(0L), trackerStep.remainingAtAnalyze)
        }

    @Test
    fun exhausted_budget_without_a_match_fails_with_time_limit_and_no_tracker_step() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.onScan = { elapsedMs += 90_000 }

            scanner(this).scanPackages(listOf("big"))

            assertEquals(1, engine.scans.size)
            val r = results.rows.getValue("big")
            assertEquals(ScanStatus.FAILED to ScanFailure.TIME_LIMIT, r.status to r.failure)
            assertTrue("a failed hash step has no step 2", trackerStep.analyzed.isEmpty())
        }

    @Test
    fun system_app_hash_only_never_binds_analyzer() =
        runTest {
            apps.install(appFacts("sys", system = true))

            assertEquals(1, scanner(this).scanPackages(listOf("sys")))

            val r = results.rows.getValue("sys")
            assertEquals(ScanStatus.COMPLETE to AppVerdict.NOT_RATED, r.status to r.verdict)
            assertTrue("nothing opened", trackerStep.opened.isEmpty())
            assertTrue("nothing analysed", trackerStep.analyzed.isEmpty())
        }

    @Test
    fun files_are_opened_before_the_hash_and_closed_after_step_two() =
        runTest {
            apps.install(appFacts("a"))
            val order = mutableListOf<String>()
            engine.onScan = { order += "hash (opened: ${trackerStep.opened.size})" }
            trackerStep.beforeAnalyze = { order += "trackers (open: ${trackerStep.handles.single().closes == 0})" }

            scanner(this).scanPackages(listOf("a"))

            assertEquals(listOf(listOf("/data/app/a/base.apk")), trackerStep.opened)
            assertEquals(listOf("hash (opened: 1)", "trackers (open: true)"), order)
            assertEquals(1, trackerStep.handles.single().closes)
        }

    @Test
    fun fds_closed_on_every_outcome() =
        runTest {
            val outcomes =
                listOf(
                    TrackerOutcome.Done(listOf("ads"), emptyList()),
                    TrackerOutcome.Failed(TrackerIssue.ANALYZER_DIED),
                    TrackerOutcome.Failed(TrackerIssue.ANALYZER_TIMEOUT),
                    TrackerOutcome.Failed(TrackerIssue.ANALYZER_UNAVAILABLE),
                    TrackerOutcome.Failed(TrackerIssue.INVALID_REPLY),
                    TrackerOutcome.Failed(TrackerIssue.UNREADABLE),
                )
            val s = scanner(this)
            outcomes.forEachIndexed { i, outcome ->
                apps.install(appFacts("a$i"))
                trackerStep.outcome = { outcome }
                s.scanPackages(listOf("a$i"))
            }
            // Step 1 throws.
            apps.install(appFacts("thrown"))
            engine.scanError = KorinException("scan failed")
            trackerStep.outcome = { TrackerOutcome.Done(emptyList(), emptyList()) }
            s.scanPackages(listOf("thrown"))
            engine.scanError = null

            assertEquals(outcomes.size + 1, trackerStep.handles.size)
            assertTrue(trackerStep.handles.all { it.closes == 1 })
            assertEquals(ScanStatus.FAILED, results.rows.getValue("thrown").status)
        }

    @Test
    fun cancelled_tracker_step_closes_the_files_and_keeps_the_row_hashed() =
        runTest {
            apps.install(appFacts("a"))
            apps.install(appFacts("b"))
            val s = scanner(this)
            val job = launch { s.scanPackages(listOf("a", "b")) }
            trackerStep.beforeAnalyze = { job.cancel() } // «Pausar» while the analyzer works on a.
            job.join()

            assertTrue(job.isCancelled)
            assertEquals(ScanStatus.HASHED, results.rows.getValue("a").status)
            assertFalse("the queue stopped at a", "b" in results.rows)
            assertEquals(1, trackerStep.handles.single().closes)
            assertEquals("idle: the analyzer is let go", 1, trackerStep.releases)
        }

    @Test
    fun the_queue_lets_the_analyzer_go_when_idle() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)

            s.scanPackages(listOf("a"))
            s.rescore(null)

            assertEquals(2, trackerStep.releases)
        }

    /**
     * General audit A-I3 (invariant #1): accessibility unreadable for an app that declares a service, with overlay and
     * SMS (H1 if it were on). The tracker step ends whole, and the row is still PARTIAL with the unknown fact marked:
     * no level at all (decisions-7 §9.2), and no alert rests on it.
     */
    @Test
    fun unreadable_risk_fact_leaves_the_row_partial_after_the_tracker_step() =
        runTest {
            apps.install(appFacts("a", accessibility = null))
            answer = policyAnswer()

            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.NOT_RATED, r.status to r.verdict)
            assertTrue("?ACCESSIBILITY_ACTIVE" in r.reasons)
            assertEquals(listOf(RiskReason.ACCESSIBILITY_ACTIVE), unknownFacts(r.reasons))
            assertNull(r.alertedKind)
        }

    /** A-I3: the known facts alone reach HIGH (H2): an unreadable accessibility does not hold the alert back. */
    @Test
    fun known_facts_reaching_high_still_alert_with_an_unreadable_fact() =
        runTest {
            apps.install(
                appFacts("a", accessibility = null).copy(deviceAdminActive = true, origin = InstallOrigin.UNKNOWN),
            )
            answer = policyAnswer()

            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertEquals("HIGH_RISK", r.alertedKind)
        }

    /** Review andc I1, rescan path: the held row keeps the new unknown mark, so the tracker step leaves it PARTIAL. */
    @Test
    fun rescan_hold_keeps_the_unknown_mark_and_is_not_complete() =
        runTest {
            val quiet = appFacts("a", accessibility = true).copy(requested = emptySet(), granted = emptySet())
            apps.install(quiet.copy(overlayAllowed = false))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("a").status)
            val updated = listOf("/data/app/a-2/base.apk")
            apps.install(appFacts("a", version = 2, paths = updated, accessibility = null))

            s.scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(2L, r.versionCode)
            assertEquals(ScanStatus.PARTIAL to AppVerdict.NOT_RATED, r.status to r.verdict)
            assertEquals(listOf(RiskReason.ACCESSIBILITY_ACTIVE), unknownFacts(r.reasons))
        }
}
