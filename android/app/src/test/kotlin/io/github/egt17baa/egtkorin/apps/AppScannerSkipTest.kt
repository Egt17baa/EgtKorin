// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerSkipTest : AppScannerFixture() {
    // ---- skipping and rescanning ----

    @Test
    fun skips_unchanged_app() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            assertEquals(1, s.scanPackages(listOf("a")))
            assertEquals(1, engine.scans.size)

            assertEquals(0, s.scanPackages(listOf("a")))
            assertEquals(0, s.scanAll())
            assertEquals(1, engine.scans.size)
            assertEquals(1, results.upserts.size)
        }

    @Test
    fun failed_app_is_retried() =
        runTest {
            apps.install(appFacts("a"))
            engine.openError = ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "not loaded")
            val s = scanner(this)
            assertEquals(1, s.scanPackages(listOf("a")))
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, results.rows.getValue("a").failure)

            engine.openError = null
            assertEquals(1, s.scanPackages(listOf("a")))

            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("a").status)
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
        }

    @Test
    fun a_session_that_cannot_open_is_tried_again_on_the_next_run() =
        runTest {
            // Whatever `open()` throws says nothing about the apps (R2 M3): the next run, unforced, scans them.
            val openErrors =
                listOf(
                    KorinException("too many scan contexts"),
                    KorinException("cannot read list /data/lists/hashes"),
                    IOException("malformed trackers.json"),
                    ScanEngineException(ScanFailure.ENGINE_ERROR, "an engine that calls its own open failure lasting"),
                    IllegalStateException("anything else"),
                )
            val s = scanner(this)
            openErrors.forEachIndexed { i, error ->
                val name = "app$i"
                apps.install(appFacts(name))
                engine.openError = error
                val told = alerts.size
                s.scanPackages(listOf(name))
                val failed = results.rows.getValue(name)
                assertEquals("$error", ScanStatus.FAILED to AppVerdict.UNSCANNED, failed.status to failed.verdict)
                assertEquals("$error", ScanFailure.ENGINE_UNAVAILABLE, failed.failure)
                assertEquals(listOf(AppVerdict.UNSCANNED), alerts.drop(told).map { it.current.verdict })

                engine.openError = null
                // «Analizar ahora» and FULL run an unforced reconcile; a package event an unforced scanPackages.
                if (i % 2 == 0) s.reconcile() else s.scanPackages(listOf(name))
                val scanned = results.rows.getValue(name)
                assertEquals("$error", ScanStatus.COMPLETE to AppVerdict.LOW, scanned.status to scanned.verdict)
            }
        }

    @Test
    fun a_failure_inside_a_scan_still_waits_a_day() =
        runTest {
            apps.install(appFacts("a"))
            engine.scanError = KorinException("unknown scan handle")
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(ScanFailure.ENGINE_ERROR, results.rows.getValue("a").failure)

            engine.scanError = null
            s.reconcile()
            assertEquals(1, engine.scans.size)
            assertEquals(ScanFailure.ENGINE_ERROR, results.rows.getValue("a").failure)
        }

    @Test
    fun lasting_failure_waits_a_day_unless_forced() =
        runTest {
            apps.install(appFacts("a"))
            engine.issues["/data/app/a/base.apk"] = "too_large"
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(ScanFailure.FILE_TOO_LARGE, results.rows.getValue("a").failure)

            assertEquals(0, s.scanPackages(listOf("a")))
            now += DAY_MS - 1
            assertEquals(0, s.scanAll())
            assertEquals(1, engine.scans.size)

            assertEquals(1, s.scanPackages(listOf("a"), force = true))
            assertEquals(2, engine.scans.size)
            now += DAY_MS
            assertEquals(1, s.scanAll())
            assertEquals(3, engine.scans.size)
        }

    @Test
    fun changed_version_is_rescanned() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", version = 2, updated = 20))

            assertEquals(1, s.scanPackages(listOf("a")))

            assertEquals(2, engine.scans.size)
            assertEquals(2L, results.rows.getValue("a").versionCode)
            assertEquals(20L, results.rows.getValue("a").lastUpdateTime)
        }

    @Test
    fun moved_paths_are_rescanned() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", paths = listOf("/data/app/other/base.apk")))

            assertEquals(1, s.scanAll())
            assertEquals(2, engine.scans.size)
        }

    @Test
    fun fullanalysis_change_is_rescanned() =
        runTest {
            store(hashOnlyRow("sys"))
            apps.install(appFacts("sys", system = true))
            settings.state.value = Settings(appScanEnabled = true, scanSystemApps = true)

            assertEquals(1, scanner(this).scanPackages(listOf("sys")))

            assertEquals(listOf(listOf("/data/app/sys/base.apk")), engine.scans)
            assertTrue(results.rows.getValue("sys").fullAnalysis)
        }

    @Test
    fun corrupt_files_cell_is_rescanned() =
        runTest {
            // ScanConverters decodes an unreadable JSON cell as an empty list.
            store(row("a", files = emptyList()))
            apps.install(appFacts("a"))

            assertEquals(1, scanner(this).scanAll())
            assertEquals(1, engine.scans.size)
            assertEquals(
                1,
                results.rows
                    .getValue("a")
                    .files.size,
            )
        }

    // ---- a verdict that was not read (Plan 5b Task 5, review T4-M3; spec §5.6, §5.12) ----

    @Test
    fun unknown_verdict_with_known_status_is_rescanned() =
        runTest {
            // An unknown stored verdict reads as UNSCANNED (Task 4); its status was read as COMPLETE or PARTIAL.
            apps.install(appFacts("a"))
            apps.install(appFacts("b"))
            store(row("a", verdict = AppVerdict.UNSCANNED, status = ScanStatus.COMPLETE))
            store(row("b", verdict = AppVerdict.UNSCANNED, status = ScanStatus.PARTIAL))
            val s = scanner(this)

            assertEquals(2, s.scanAll())

            assertEquals(listOf(listOf("/data/app/a/base.apk"), listOf("/data/app/b/base.apk")), engine.scans)
            for (name in listOf("a", "b")) {
                assertEquals(name, AppVerdict.LOW, results.rows.getValue(name).verdict)
                assertEquals(name, ScanStatus.COMPLETE, results.rows.getValue(name).status)
            }
            // Analysed again, they are skipped as usual.
            assertEquals(0, s.scanAll())
            assertEquals(2, engine.scans.size)
        }

    @Test
    fun unknown_verdict_is_rescanned_not_rematched_or_rescored() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val unread = row("a", verdict = AppVerdict.UNSCANNED, status = ScanStatus.COMPLETE, hashesListAt = 50)
            store(unread)
            val s = scanner(this)

            // A re-score never turns it into a verdict from the facts alone.
            assertEquals(0, s.rescore(null))
            assertEquals(unread, results.rows.getValue("a"))

            // A newer hash list: it is analysed from its APKs, not re-matched from its stored hashes.
            assertEquals(0, s.rematchHashes())
            assertTrue(engine.matched.isEmpty())
            assertEquals(listOf(listOf("/data/app/a/base.apk")), engine.scans)
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
        }

    @Test
    fun unknown_enum_row_is_rescanned_on_next_pass() =
        runTest {
            // An unknown stored status reads as FAILED (Task 4) and a valid FAILED row always has a failure: a FAILED
            // row without one was not written as FAILED, so the next pass analyses it again, unforced and the same day.
            apps.install(appFacts("a"))
            store(row("a", status = ScanStatus.FAILED, failure = null, verdict = AppVerdict.UNSCANNED, scannedAt = now))
            val s = scanner(this)

            assertEquals(1, s.scanAll())

            assertEquals(listOf(listOf("/data/app/a/base.apk")), engine.scans)
            assertEquals(ScanStatus.COMPLETE to AppVerdict.LOW, statusAndVerdict("a"))
            assertEquals(0, s.scanAll())
        }

    @Test
    fun hashed_row_is_never_skipped_while_its_tracker_step_is_pending() =
        runTest {
            apps.install(appFacts("a"))
            store(row("a", status = ScanStatus.HASHED))
            trackerStep.outcome = { TrackerOutcome.Failed(TrackerIssue.ANALYZER_UNAVAILABLE) }
            val s = scanner(this)

            assertEquals(0, s.scanAll())
            assertEquals(0, s.scanAll())

            assertEquals("tried on every pass", 2, trackerStep.analyzed.size)
            assertEquals(0, engine.scans.size)
            assertEquals(ScanStatus.HASHED, results.rows.getValue("a").status)
        }
}
