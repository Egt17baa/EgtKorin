// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerChunkTest : AppScannerFixture() {
    @Test
    fun app_with_65_paths_is_scanned_in_two_calls() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            trackerStep.outcome = { TrackerOutcome.Done(listOf("ads"), listOf("dex_too_large")) }
            engine.malware += hashOf(paths.last())

            scanner(this).scanPackages(listOf("big"))

            assertEquals(listOf(paths.take(64), paths.drop(64)), engine.scans)
            val still = listOf(AppBudget.TIME_MS, AppBudget.TIME_MS)
            assertEquals("one app budget, the clock still", still, engine.budgets)
            assertEquals("step 2 reads every file of the app", listOf(paths), trackerStep.analyzed)
            val r = results.rows.getValue("big")
            assertEquals(paths.map { it.substringAfterLast('/') }, r.files.map { it.name })
            assertEquals(AppVerdict.KNOWN_MALWARE, r.verdict)
            assertEquals(listOf("ads"), r.trackers)
            assertEquals(listOf("dex_too_large"), r.trackerIssues)
        }

    @Test
    fun chunk_failure_keeps_known_hit_of_earlier_chunk() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.malware += hashOf(paths.first())
            engine.callErrors[1] = KorinException("scan failed")

            assertEquals(1, scanner(this).scanPackages(listOf("big")))

            val r = results.rows.getValue("big")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertEquals(ScanFailure.ENGINE_ERROR, r.failure)
            assertEquals(paths.take(64).map { it.substringAfterLast('/') }, r.files.map { it.name })
            assertTrue(r.files.first().known)
            assertEquals(1, engine.closes)
        }

    @Test
    fun chunk_failure_stops_before_the_later_chunks() =
        runTest {
            // Three calls (64 + 64 + 1): the second fails, so the third is never made.
            val paths = List(129) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.malware += hashOf(paths.first())
            engine.callErrors[1] = KorinException("scan failed")

            assertEquals(1, scanner(this).scanPackages(listOf("big")))

            assertEquals(listOf(paths.take(64), paths.subList(64, 128)), engine.scans)
            val r = results.rows.getValue("big")
            assertEquals(paths.take(64).map { it.substringAfterLast('/') }, r.files.map { it.name })
            assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertEquals(1, engine.closes)
        }

    @Test
    fun chunk_failure_without_known_hit_is_failed() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.callErrors[1] = ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "unlinked")

            assertEquals(1, scanner(this).scanPackages(listOf("big")))

            val r = results.rows.getValue("big")
            assertEquals(ScanStatus.FAILED to AppVerdict.UNSCANNED, r.status to r.verdict)
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, r.failure)
            assertTrue(r.reasons.isEmpty())
        }

    @Test
    fun cancellation_in_a_later_chunk_propagates() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.malware += hashOf(paths.first())
            engine.callErrors[1] = CancellationException("stopped")
            try {
                scanner(this).scanPackages(listOf("big"))
                fail("cancellation must propagate")
            } catch (_: CancellationException) {
                // expected
            }
            assertNull(results.rows["big"])
            assertEquals(1, engine.closes)
        }

    @Test
    fun cancellation_between_chunks_stops_before_the_next_call() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            val s = scanner(this)
            lateinit var job: Job
            engine.onScan = { job.cancel() } // «Pausar» while the first call runs
            job = launch { s.scanPackages(listOf("big")) }

            job.join()

            assertTrue(job.isCancelled)
            assertEquals(1, engine.scans.size)
            assertNull(results.rows["big"])
            assertEquals(1, engine.closes)
        }

    @Test
    fun app_over_256_paths_is_package_unreadable() =
        runTest {
            apps.install(appFacts("huge", paths = List(257) { "/data/app/huge/split_$it.apk" }))

            scanner(this).scanPackages(listOf("huge"))

            assertTrue(engine.scans.isEmpty())
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, results.rows.getValue("huge").failure)
        }
}
