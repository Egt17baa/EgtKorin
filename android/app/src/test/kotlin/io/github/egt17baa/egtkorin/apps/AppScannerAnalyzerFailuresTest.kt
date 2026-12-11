// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
}
