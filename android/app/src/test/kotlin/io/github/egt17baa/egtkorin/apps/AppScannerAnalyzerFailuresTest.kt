// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A failing analyzer on apps (director decisions 5 §2, Minor 8): three failures in a row stop step 2 for the pass,
 * and only a new analyzer version retries the apps it left incomplete. Verdicts and alerts never change.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerAnalyzerFailuresTest : AppScannerFixture() {
    private fun path(name: String) = "/data/app/$name/base.apk"

    /** Step 2 answers [issues] by app name, in order; an app not named gets its trackers whole. */
    private fun failing(vararg issues: Pair<String, String>) {
        val byPath = issues.associate { (name, issue) -> path(name) to issue }
        trackerStep.outcome = { paths ->
            byPath[paths.single()]?.let { TrackerOutcome.Failed(it) } ?: TrackerOutcome.Done(emptyList(), emptyList())
        }
    }

    /** The apps step 2 analysed, by name, in order. */
    private fun analyzedApps(): List<String> {
        val paths = trackerStep.analyzed.map { it.single() }
        return paths.map { it.substringAfter("/data/app/").substringBefore('/') }
    }

    @Test
    fun three_analyzer_failures_in_a_row_stop_the_tracker_step() =
        runTest {
            listOf("a", "b", "c", "d", "e").forEach { apps.install(appFacts(it)) }
            engine.malware += hashOf(path("d"))
            answer = policyAnswer()
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 3)
            analyzerVersion = 4
            failing(
                "a" to TrackerIssue.ANALYZER_DIED,
                "b" to TrackerIssue.ANALYZER_TIMEOUT,
                "c" to TrackerIssue.ANALYZER_DIED,
            )

            scanner(this).reconcile()

            assertEquals("the fourth and fifth apps never reach the analyzer", listOf("a", "b", "c"), analyzedApps())
            listOf("a" to TrackerIssue.ANALYZER_DIED, "b" to TrackerIssue.ANALYZER_TIMEOUT).forEach { (name, issue) ->
                val r = results.rows.getValue(name)
                assertEquals("the three keep their issue", ScanStatus.PARTIAL, r.status)
                assertEquals(listOf(issue), r.trackerIssues)
            }
            // Pending, not marked: step 1 ran, the verdict is stored and alerted.
            val d = results.rows.getValue("d")
            assertEquals(ScanStatus.HASHED to AppVerdict.KNOWN_MALWARE, d.status to d.verdict)
            assertEquals(emptyList<String>(), d.trackerIssues)
            assertEquals("KNOWN_MALWARE", d.alertedKind)
            assertEquals(ScanStatus.HASHED, results.rows.getValue("e").status)
            assertEquals("the stop is recorded", now, cursor.state.value.trackerStepStoppedMs)
            val recorded = cursor.state.value.analyzerVersion
            assertEquals("a stopped pass records no version: what it skipped keeps its retry", 3, recorded)

            // The next pass (the analyzer recovered) runs step 2 of the pending apps, and of the failed ones: the
            // version changed since the last pass that ended.
            trackerStep.analyzed.clear()
            failing()
            scanner(this).reconcile()

            assertEquals(listOf("a", "b", "c", "d", "e"), analyzedApps())
            val after = results.rows.getValue("d")
            assertEquals(ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE, after.status to after.verdict)
            assertEquals("no alert told again", 1, alerts.count { it.current.packageName == "d" })
            assertEquals(4, cursor.state.value.analyzerVersion)
            assertNull("a healthy pass clears the stop", cursor.state.value.trackerStepStoppedMs)
        }

    @Test
    fun a_success_in_between_resets_the_count() =
        runTest {
            listOf("a", "b", "c", "d", "e", "f").forEach { apps.install(appFacts(it)) }
            failing(
                "a" to TrackerIssue.ANALYZER_DIED,
                "b" to TrackerIssue.ANALYZER_DIED,
                "d" to TrackerIssue.ANALYZER_TIMEOUT,
                "e" to TrackerIssue.ANALYZER_DIED,
                // Not the analyzer's failure: the analyzer answered.
                "f" to TrackerIssue.INVALID_REPLY,
            )

            scanner(this).reconcile()

            assertEquals(listOf("a", "b", "c", "d", "e", "f"), analyzedApps())
            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("c").status)
            assertNull(cursor.state.value.trackerStepStoppedMs)
        }

    @Test
    fun unavailable_neither_counts_nor_resets() =
        runTest {
            listOf("a", "b", "c", "d").forEach { apps.install(appFacts(it)) }
            failing(
                "a" to TrackerIssue.ANALYZER_DIED,
                "b" to TrackerIssue.ANALYZER_UNAVAILABLE,
                "c" to TrackerIssue.ANALYZER_DIED,
                "d" to TrackerIssue.ANALYZER_DIED,
            )

            scanner(this).reconcile()

            assertEquals("all four reached the analyzer", listOf("a", "b", "c", "d"), analyzedApps())
            assertEquals(ScanStatus.HASHED, results.rows.getValue("b").status)
            val stopped = cursor.state.value.trackerStepStoppedMs
            assertEquals("three failures in a row, the unavailable one aside", now, stopped)
        }

    /** Stored rows: [failed] apps left PARTIAL by [issue] in an earlier pass, all unchanged. */
    private fun storeIncomplete(vararg rows: Pair<String, String>) {
        rows.forEach { (name, issue) ->
            apps.install(appFacts(name))
            store(row(name, status = ScanStatus.PARTIAL).copy(trackerIssues = listOf(issue)))
        }
    }

    @Test
    fun new_analyzer_version_retries_the_apps_it_left_incomplete() =
        runTest {
            storeIncomplete(
                "a" to TrackerIssue.ANALYZER_DIED,
                "b" to TrackerIssue.ANALYZER_TIMEOUT,
                "c" to TrackerIssue.INVALID_REPLY,
            )
            apps.install(appFacts("k"))
            engine.malware += hashOf(path("k"))
            store(
                row("k", status = ScanStatus.PARTIAL, verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList())
                    .copy(trackerIssues = listOf(TrackerIssue.ANALYZER_DIED), alertedKind = "KNOWN_MALWARE"),
            )
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 1)
            analyzerVersion = 2

            scanner(this).reconcile()

            assertEquals("only step 2, only the analyzer's failures", listOf("a", "b", "k"), analyzedApps())
            assertEquals("nothing hashed again", emptyList<List<String>>(), engine.scans)
            listOf("a", "b").forEach { assertEquals(ScanStatus.COMPLETE, results.rows.getValue(it).status) }
            assertEquals(listOf(TrackerIssue.INVALID_REPLY), results.rows.getValue("c").trackerIssues)
            val k = results.rows.getValue("k")
            assertEquals(ScanStatus.COMPLETE to AppVerdict.KNOWN_MALWARE, k.status to k.verdict)
            assertEquals("KNOWN_MALWARE", k.alertedKind)
            assertEquals("no alert told", emptyList<Alert>(), alerts)
            assertEquals(2, cursor.state.value.analyzerVersion)
        }

    @Test
    fun same_analyzer_version_retries_nothing() =
        runTest {
            storeIncomplete("a" to TrackerIssue.ANALYZER_DIED, "b" to TrackerIssue.ANALYZER_TIMEOUT)
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 2)
            analyzerVersion = 2

            scanner(this).reconcile()

            assertEquals(emptyList<String>(), analyzedApps())
            assertEquals(listOf(TrackerIssue.ANALYZER_DIED), results.rows.getValue("a").trackerIssues)

            // A version that cannot be read retries nothing and records nothing.
            analyzerVersion = null
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 1)
            scanner(this).reconcile()

            assertEquals(emptyList<String>(), analyzedApps())
            assertEquals(1, cursor.state.value.analyzerVersion)
        }

    // ---- director decisions 6 §1: the version is recorded and the stop cleared only after a healthy full pass ----

    @Test
    fun retried_row_that_meets_an_unavailable_analyzer_keeps_its_retry() =
        runTest {
            storeIncomplete("a" to TrackerIssue.ANALYZER_DIED)
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 1)
            analyzerVersion = 2
            failing("a" to TrackerIssue.ANALYZER_UNAVAILABLE)

            scanner(this).reconcile()

            assertEquals(listOf("a"), analyzedApps())
            assertEquals(listOf(TrackerIssue.ANALYZER_DIED), results.rows.getValue("a").trackerIssues)
            assertEquals("not a healthy pass: no version recorded", 1, cursor.state.value.analyzerVersion)

            failing()
            scanner(this).reconcile()

            assertEquals("retried again in the next pass", listOf("a", "a"), analyzedApps())
            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("a").status)
            assertEquals(2, cursor.state.value.analyzerVersion)
        }

    @Test
    fun retried_row_that_fails_again_is_recorded_and_not_retried() =
        runTest {
            storeIncomplete("a" to TrackerIssue.ANALYZER_DIED, "b" to TrackerIssue.ANALYZER_TIMEOUT)
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 1)
            analyzerVersion = 2
            failing("a" to TrackerIssue.ANALYZER_DIED)

            scanner(this).reconcile()

            assertEquals(listOf("a", "b"), analyzedApps())
            assertEquals("a failure again, fewer than three in a row: recorded", 2, cursor.state.value.analyzerVersion)

            scanner(this).reconcile()

            assertEquals("no more retries for an app that breaks the analyzer", listOf("a", "b"), analyzedApps())
            assertEquals(listOf(TrackerIssue.ANALYZER_DIED), results.rows.getValue("a").trackerIssues)
        }

    @Test
    fun cancelled_pass_records_nothing() =
        runTest {
            storeIncomplete("a" to TrackerIssue.ANALYZER_DIED, "b" to TrackerIssue.ANALYZER_DIED)
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 1, trackerStepStoppedMs = 7)
            analyzerVersion = 2
            val s = scanner(this)
            val job = launch { s.reconcile() }
            trackerStep.beforeAnalyze = { job.cancel() } // «Pausar» midway.
            job.join()

            assertTrue(job.isCancelled)
            val before = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 1, trackerStepStoppedMs = 7)
            assertEquals(before, cursor.state.value)
        }

    @Test
    fun a_stop_is_cleared_only_by_a_healthy_full_pass() =
        runTest {
            listOf("a", "b", "c").forEach { apps.install(appFacts(it)) }
            analyzerVersion = 2
            cursor.state.value = ScanCursor(initialScanDoneMs = 1, analyzerVersion = 2)
            val died = TrackerIssue.ANALYZER_DIED
            failing("a" to died, "b" to died, "c" to died)
            scanner(this).reconcile()
            assertEquals(now, cursor.state.value.trackerStepStoppedMs)

            // Stopped twice: the later time.
            apps.install(appFacts("d"))
            apps.install(appFacts("e"))
            apps.install(appFacts("f"))
            now += 1_000
            failing("d" to died, "e" to died, "f" to died)
            scanner(this).reconcile()
            assertEquals(now, cursor.state.value.trackerStepStoppedMs)
            val stoppedAt = now

            // A pass without a stop but with the analyzer unavailable: the fault has not been seen to go away.
            apps.install(appFacts("g"))
            failing("g" to TrackerIssue.ANALYZER_UNAVAILABLE)
            scanner(this).reconcile()
            assertEquals(stoppedAt, cursor.state.value.trackerStepStoppedMs)

            // Single apps never clear it, nor record the version.
            analyzerVersion = 3
            failing()
            scanner(this).scanPackages(listOf("g"))
            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("g").status)
            assertEquals(stoppedAt, cursor.state.value.trackerStepStoppedMs)
            assertEquals("scanPackages records no version", 2, cursor.state.value.analyzerVersion)

            // A healthy full pass clears it, in the same write as the version.
            scanner(this).reconcile()
            assertNull(cursor.state.value.trackerStepStoppedMs)
            assertEquals(3, cursor.state.value.analyzerVersion)
        }

    @Test
    fun no_stored_version_retries_once_then_records_it() =
        runTest {
            storeIncomplete("a" to TrackerIssue.ANALYZER_TIMEOUT)
            cursor.state.value = ScanCursor(initialScanDoneMs = 1)
            analyzerVersion = 2
            failing("a" to TrackerIssue.ANALYZER_TIMEOUT)

            scanner(this).reconcile()

            assertEquals("one retry after the update", listOf("a"), analyzedApps())
            assertEquals(2, cursor.state.value.analyzerVersion)

            scanner(this).reconcile()
            assertEquals("no loop", listOf("a"), analyzedApps())
        }
}
