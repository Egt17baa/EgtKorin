// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerStoreTest : AppScannerFixture() {
    // ---- what is stored ----

    @Test
    fun scan_stores_facts_files_and_risk() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            trackerStep.outcome = { TrackerOutcome.Done(listOf("firebase"), emptyList()) }
            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertEquals(ScanStatus.COMPLETE, r.status)
            assertNull(r.failure)
            assertEquals(listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS"), r.reasons)
            assertEquals(listOf(ScannedFile("base.apk", hashOf("/data/app/a/base.apk"), false, null)), r.files)
            assertEquals(listOf("firebase"), r.trackers)
            assertEquals(emptyList<String>(), r.trackerIssues)
            assertEquals(listOf(AppBudget.TIME_MS), engine.budgets)
            assertEquals("Label a", r.label)
            assertEquals("v1", r.versionName)
            assertEquals("/data/app/a/base.apk", r.pathsKey)
            assertEquals("sig-1", r.signingDigest)
            assertEquals(100L, r.hashesListAtUnix)
            assertEquals(now, r.scannedAtMs)
            assertEquals(1, engine.closes)
        }

    @Test
    fun hash_list_stamp_is_read_before_the_engine_opens() =
        runTest {
            apps.install(appFacts("a"))
            scanner(this).scanPackages(listOf("a"))

            assertEquals(listOf("hashesAt", "open"), events)
        }

    @Test
    fun package_removed_during_scan_is_dropped() =
        runTest {
            store(row("a", version = 0))
            apps.install(appFacts("a"))
            engine.onScan = { apps.installed.remove("a") }
            engine.scanError = ScanEngineException(ScanFailure.ENGINE_ERROR, "file vanished")

            assertEquals(0, scanner(this).scanPackages(listOf("a")))

            assertNull(results.rows["a"])
            assertTrue(alerts.isEmpty())
        }

    @Test
    fun app_replaced_during_scan_is_scanned_again_with_new_facts() =
        runTest {
            apps.install(appFacts("a"))
            engine.issues["/data/app/a/base.apk"] = "unreadable"
            engine.onScan = { paths ->
                if (paths == listOf("/data/app/a/base.apk")) {
                    apps.install(appFacts("a", version = 2, paths = listOf("/data/app/a2/base.apk")))
                }
            }

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            assertEquals(2, engine.scans.size)
            val r = results.rows.getValue("a")
            assertEquals(2L, r.versionCode)
            assertEquals(ScanStatus.COMPLETE, r.status)
        }

    @Test
    fun unreadable_file_of_unchanged_app_stores_the_failure_once() =
        runTest {
            apps.install(appFacts("a"))
            engine.issues["/data/app/a/base.apk"] = "unreadable"

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            assertEquals(1, engine.scans.size)
            assertEquals(ScanFailure.FILE_UNREADABLE, results.rows.getValue("a").failure)
            assertEquals(AppVerdict.UNSCANNED, results.rows.getValue("a").verdict)
        }

    @Test
    fun system_app_only_hash_checked_by_default() =
        runTest {
            apps.install(appFacts("sys", system = true, accessibility = true))
            scanner(this).scanPackages(listOf("sys"))

            assertEquals(listOf(listOf("/data/app/sys/base.apk")), engine.scans)
            val r = results.rows.getValue("sys")
            assertEquals(AppVerdict.NOT_RATED, r.verdict)
            assertFalse(r.fullAnalysis)
            assertTrue(r.reasons.isEmpty())
            // Hash-only: no tracker step, so the analyzer is never opened and the row is whole.
            assertEquals(emptyList<List<String>>(), trackerStep.opened)
            assertEquals(emptyList<String>(), r.trackerIssues)
            assertEquals(ScanStatus.COMPLETE, r.status)
        }

    @Test
    fun system_app_fully_scanned_when_setting_on() =
        runTest {
            settings.state.value = Settings(appScanEnabled = true, scanSystemApps = true)
            apps.install(appFacts("sys", system = true, accessibility = true))
            scanner(this).scanPackages(listOf("sys"))

            assertEquals(listOf(listOf("/data/app/sys/base.apk")), engine.scans)
            assertEquals(AppVerdict.HIGH, results.rows.getValue("sys").verdict)
            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("sys").status)
            assertEquals("a full analysis has step 2", listOf(listOf("/data/app/sys/base.apk")), trackerStep.analyzed)
        }

    @Test
    fun system_app_fully_scanned_when_root_suspected() =
        runTest {
            suBinary = true
            apps.install(appFacts("sys", system = true))
            val s = scanner(this)
            s.scanPackages(listOf("sys"))

            assertEquals(listOf(listOf("/data/app/sys/base.apk")), engine.scans)
            assertTrue(results.rows.getValue("sys").fullAnalysis)
            assertEquals(setOf(RootSignal.SU_BINARY), s.rootSignals.value)
        }

    @Test
    fun a_root_probe_that_does_not_answer_keeps_the_last_answer() =
        runTest {
            // A userdebug ROM whose only hint is DEBUGGABLE_BUILD, and a `getprop` that times out once (R1-2).
            val debuggable = mapOf("ro.debuggable" to "1", "ro.secure" to "1")
            apps.install(appFacts("sys", system = true, accessibility = true))
            val s = scanner(this)
            props = debuggable
            s.reconcile()
            assertEquals(AppVerdict.HIGH, results.rows.getValue("sys").verdict)
            assertEquals(1, engine.scans.size)
            assertEquals(1, alerts.size)

            props = mapOf("ro.debuggable" to null, "ro.secure" to null)
            s.reconcile()
            props = debuggable
            s.reconcile()

            assertEquals("no rescan of the system app", 1, engine.scans.size)
            assertEquals("no alert posted again", 1, alerts.size)
            assertEquals(AppVerdict.HIGH, results.rows.getValue("sys").verdict)
            assertEquals(setOf(RootSignal.DEBUGGABLE_BUILD), s.rootSignals.value)
        }

    @Test
    fun a_first_root_probe_that_does_not_answer_is_no_signal() =
        runTest {
            apps.install(appFacts("sys", system = true, accessibility = true))
            val s = scanner(this)
            props = mapOf("ro.debuggable" to null, "ro.secure" to null)
            s.reconcile()
            assertFalse(results.rows.getValue("sys").fullAnalysis)
            assertEquals(emptySet<RootSignal>(), s.rootSignals.value)

            props = mapOf("ro.debuggable" to "1", "ro.secure" to "1")
            s.reconcile()
            assertTrue(results.rows.getValue("sys").fullAnalysis)
            assertEquals(AppVerdict.HIGH, results.rows.getValue("sys").verdict)
        }

    @Test
    fun self_package_never_scanned() =
        runTest {
            apps.install(appFacts(SELF))
            store(row(SELF))
            val s = scanner(this)

            assertEquals(0, s.scanPackages(listOf(SELF)))
            assertNull(results.rows[SELF])
            store(row(SELF))
            assertEquals(0, s.scanAll())
            assertEquals(0, s.reconcile())

            assertTrue(engine.scans.isEmpty())
            assertNull(results.rows[SELF])
            assertFalse(SELF in apps.factsCalls)
        }

    @Test
    fun facts_exception_saves_package_unreadable() =
        runTest {
            apps.throwing["a"] = IllegalStateException("package manager died")

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.FAILED, r.status)
            assertEquals(AppVerdict.UNSCANNED, r.verdict)
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, r.failure)
            assertEquals("a", r.label)
            assertTrue(engine.scans.isEmpty())
        }

    @Test
    fun facts_exception_in_a_pass_uses_the_listed_summary() =
        runTest {
            apps.install(appFacts("a", version = 7, updated = 70))
            apps.throwing["a"] = IllegalStateException("package manager died")

            assertEquals(1, scanner(this).scanAll())

            val r = results.rows.getValue("a")
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, r.failure)
            assertEquals(7L, r.versionCode)
            assertEquals(70L, r.lastUpdateTime)
            assertEquals("a", r.label)
        }

    @Test
    fun empty_apk_paths_saves_package_unreadable() =
        runTest {
            apps.install(appFacts("a", paths = emptyList()))

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, r.failure)
            assertEquals(ScanStatus.FAILED, r.status)
            assertEquals("Label a", r.label)
            assertTrue(engine.scans.isEmpty())
        }

    @Test
    fun engine_unavailable_saves_failed() =
        runTest {
            apps.install(appFacts("a"))
            engine.openError = ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "not loaded")

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.FAILED, r.status)
            assertEquals(AppVerdict.UNSCANNED, r.verdict)
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, r.failure)
        }

    @Test
    fun linkage_error_saves_engine_unavailable() =
        runTest {
            apps.install(appFacts("a"))
            apps.install(appFacts("b"))
            engine.openError = NoClassDefFoundError("io/github/egt17baa/egtkorin/core/KorinNative")

            assertEquals(2, scanner(this).scanAll())

            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, results.rows.getValue("a").failure)
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, results.rows.getValue("b").failure)
            assertEquals("one failed open per batch", 1, engine.opens)
        }

    @Test
    fun engine_failure_keeps_valid_result_of_unchanged_app() =
        runTest {
            val malware = row("a", verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList())
            store(malware)
            apps.install(appFacts("a"))
            engine.openError = KorinException("too many scan contexts")

            assertEquals(0, scanner(this).scanPackages(listOf("a"), force = true))

            assertEquals(malware, results.rows.getValue("a"))
            assertTrue(alerts.isEmpty())
        }

    @Test
    fun failed_row_always_has_a_failure() =
        runTest {
            apps.install(appFacts("nolist"))
            engine.hashesLoaded = false
            val s = scanner(this)
            s.scanPackages(listOf("nolist"))
            assertEquals(ScanFailure.NO_HASH_LIST, results.rows.getValue("nolist").failure)
            assertNull(results.rows.getValue("nolist").hashesListAtUnix)

            for (r in results.rows.values) {
                if (r.status == ScanStatus.FAILED) assertNotNull(r.packageName, r.failure)
            }
        }

    @Test
    fun tracker_time_limit_stays_partial_with_risk() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            trackerStep.outcome = { TrackerOutcome.Done(emptyList(), listOf("time_limit")) }
            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL, r.status)
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertNull(r.failure)
            assertTrue(r.fullAnalysis)
            assertEquals(listOf("time_limit"), r.trackerIssues)
        }
}
