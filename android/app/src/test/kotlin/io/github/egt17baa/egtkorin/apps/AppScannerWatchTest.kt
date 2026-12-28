// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The stored level of each app ([watchOf]): when it is worked out, when it is kept, and what it never touches. */
@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerWatchTest : AppScannerFixture() {
    private val values = listOf("0b".repeat(32))

    /** A row of a version that had no levels. */
    private fun migrated(row: AppScanResultEntity): AppScanResultEntity =
        row.copy(watchLevel = null, watchState = WatchState.PENDING, monitoringMark = null, pairValues = null)

    private fun stored(name: String): AppScanResultEntity = results.rows.getValue(name)

    private fun watch(name: String): Watch = stored(name).run { Watch(watchLevel, watchState) }

    /** From outside a store, with no icon, reading the screen and with the microphone: H6 and the third level. */
    private fun hiddenAccess(name: String): AppFacts =
        appFacts(name, accessibility = true).copy(
            requested = setOf(SensitivePermission.RECORD_AUDIO),
            granted = setOf(SensitivePermission.RECORD_AUDIO),
            overlayAllowed = false,
            hiddenFromLauncher = true,
            origin = InstallOrigin.UNKNOWN,
            installerPackage = null,
            fromGooglePlay = false,
        )

    @Test
    fun a_scan_stores_the_level_and_a_failed_one_none() =
        runTest {
            apps.install(hiddenAccess("a"))
            apps.install(appFacts("b").copy(monitoring = MonitoringMark.OTHER))
            apps.install(appFacts("c").copy(monitoring = null))
            val s = scanner(this)
            s.scanPackages(listOf("a", "b", "c"))

            assertEquals(Watch(WatchLevel.HIDDEN_ACCESS, WatchState.KNOWN), watch("a"))
            assertEquals(Watch(WatchLevel.DECLARED, WatchState.KNOWN), watch("b"))
            assertEquals(Watch(null, WatchState.UNKNOWN), watch("c"))

            engine.scanError = IllegalStateException("engine died")
            apps.install(hiddenAccess("a").run { copy(summary = summary.copy(versionCode = 2)) })
            s.scanPackages(listOf("a"))
            assertEquals(ScanStatus.FAILED, stored("a").status)
            assertEquals(Watch(null, WatchState.PENDING), watch("a"))
        }

    @Test
    fun migrated_rows_are_pending_until_their_facts_are_read() =
        runTest {
            val before =
                listOf(
                    row("low"),
                    row("unread"),
                    row("malware", verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList()),
                    failedRow("failed"),
                    hashOnlyRow("sys"),
                    row("broken"),
                    row("gone", verdict = AppVerdict.KNOWN_MALWARE),
                ).map(::migrated)
            before.forEach(::store)
            for (row in before.dropLast(1)) {
                val name = row.packageName
                apps.install(appFacts(name, system = row.system).copy(pairValues = values))
            }
            apps.install(appFacts("unread").copy(monitoring = null, pairValues = values))
            apps.throwing["broken"] = IllegalStateException("package manager died")

            scanner(this).reconcile()

            assertTrue("no APK is read for it", engine.scans.isEmpty())
            for (name in listOf("low", "malware", "failed", "sys")) {
                assertEquals(name, Watch(null, WatchState.KNOWN), watch(name))
                assertEquals(name, MonitoringMark.NONE to values, stored(name).run { monitoringMark to pairValues })
            }
            assertEquals(Watch(null, WatchState.UNKNOWN), watch("unread"))
            assertEquals(null to values, stored("unread").run { monitoringMark to pairValues })
            assertEquals("not read: as it was", before.first { it.packageName == "broken" }, stored("broken"))
            assertNull(results.rows["gone"])
            assertTrue("a level is no alert", alerts.isEmpty())
        }

    @Test
    fun known_malware_row_keeps_verdict_and_gets_its_level() =
        runTest {
            val malware =
                migrated(row("a", verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList()))
                    .copy(alertedKind = AlertKind.KNOWN_MALWARE.name)
            store(malware)
            apps.install(hiddenAccess("a"))
            val s = scanner(this)

            assertEquals("not a re-scored row", 0, s.reconcile())

            val filled =
                malware.copy(
                    watchLevel = WatchLevel.HIDDEN_ACCESS,
                    watchState = WatchState.KNOWN,
                    monitoringMark = MonitoringMark.NONE,
                    pairValues = emptyList(),
                )
            assertEquals(filled, stored("a"))
            assertTrue(alerts.isEmpty())

            // It follows the facts of its app, and writes nothing while they stay.
            results.writes.clear()
            s.reconcile()
            assertTrue(results.writes.isEmpty())
            apps.install(hiddenAccess("a").copy(hiddenFromLauncher = false))
            s.reconcile()
            assertEquals(filled.copy(watchLevel = null), stored("a"))
        }

    @Test
    fun new_reasons_of_a_high_row_do_not_alert_again() =
        runTest {
            answer = policyAnswer()
            val reasons = listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS")
            store(migrated(row("a", verdict = AppVerdict.HIGH, reasons = reasons)).copy(alertedKind = "HIGH_RISK"))
            apps.install(appFacts("a", accessibility = true).copy(declaresKeyboard = true, keyboardSelected = true))

            assertEquals(1, scanner(this).rescore())

            assertEquals(reasons + "KEYBOARD_SELECTED", stored("a").reasons)
            assertEquals("the mark stays", "HIGH_RISK", stored("a").alertedKind)
            assertTrue(alerts.all { AlertPolicy.action(it.current, false) == AlertAction.None })
        }

    @Test
    fun a_level_that_changes_alone_is_written_without_telling_the_alerts() =
        runTest {
            val risk = listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS")
            val high = migrated(row("a", verdict = AppVerdict.HIGH, reasons = risk)).copy(alertedKind = "HIGH_RISK")
            store(high)
            apps.install(appFacts("a", accessibility = true).copy(monitoring = MonitoringMark.OTHER))
            val s = scanner(this)

            assertEquals(1, s.rescore())

            val expected =
                high.copy(
                    watchLevel = WatchLevel.DECLARED,
                    watchState = WatchState.KNOWN,
                    monitoringMark = MonitoringMark.OTHER,
                    pairValues = emptyList(),
                )
            assertEquals(expected, stored("a"))
            assertEquals(listOf("watch a"), results.writes)
            assertTrue(alerts.isEmpty())
            assertEquals("the second writes nothing", 0, s.rescore())
        }

    @Test
    fun row_that_becomes_high_by_a_new_rule_alerts_once() =
        runTest {
            answer = policyAnswer()
            val reasons = listOf("ACCESSIBILITY_ACTIVE", "HIDDEN_FROM_LAUNCHER", "UNKNOWN_SOURCE", "CAMERA_OR_MIC")
            store(migrated(row("a", verdict = AppVerdict.MEDIUM, reasons = reasons)))
            apps.install(hiddenAccess("a"))
            val s = scanner(this)

            repeat(2) { s.rescore() }

            assertEquals(AppVerdict.HIGH to "HIGH_RISK", stored("a").run { verdict to alertedKind })
            assertEquals(1, alerts.size)
            assertEquals(Watch(WatchLevel.HIDDEN_ACCESS, WatchState.KNOWN), watch("a"))
        }

    @Test
    fun level_held_when_a_deciding_fact_is_unread() =
        runTest {
            val held = Watch(WatchLevel.HIDDEN_ACCESS, WatchState.UNKNOWN)
            val s = scanner(this)
            for ((what, unread) in listOf<Pair<String, (AppFacts) -> AppFacts>>(
                "accessibility" to { it.copy(accessibilityEnabled = null) },
                "icon" to { it.copy(hiddenFromLauncher = null) },
                "origin" to { it.copy(origin = InstallOrigin.UNREADABLE) },
            )) {
                val f = hiddenAccess("a")
                apps.install(f)
                s.scanPackages(listOf("a"), force = true)
                assertEquals(what, Watch(WatchLevel.HIDDEN_ACCESS, WatchState.KNOWN), watch("a"))
                apps.install(unread(f))
                s.rescore()
                assertEquals(what, held, watch("a"))
                assertEquals("$what: written once", 0, s.rescore())
                s.scanPackages(listOf("a"), force = true)
                assertEquals("$what: scanned again", held, watch("a"))
                // Read, and not so any more: the level goes.
                apps.install(f.copy(accessibilityEnabled = false))
                s.rescore()
                assertEquals(what, Watch(null, WatchState.KNOWN), watch("a"))
            }
        }

    /** What cannot give the stored level any more, whatever the fact not read says, does not hold it. */
    @Test
    fun a_level_out_of_reach_is_not_held() =
        runTest {
            apps.install(hiddenAccess("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val shown = hiddenAccess("a").copy(hiddenFromLauncher = false)
            apps.install(shown.copy(monitoring = null, accessibilityEnabled = null))
            store(stored("a").copy(monitoringMark = null))

            s.rescore()

            assertEquals(Watch(null, WatchState.UNKNOWN), watch("a"))
        }

    /** Reading it opens the files of the app: only when they may be others, or when it is not known. */
    @Test
    fun what_an_app_declares_is_read_again_only_when_it_may_have_changed() =
        runTest {
            store(row("a").copy(monitoringMark = MonitoringMark.CHILD, watchLevel = WatchLevel.DECLARED))
            store(row("malware", verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList()))
            store(row("unread").copy(monitoringMark = null, watchState = WatchState.UNKNOWN))
            store(row("updated"))
            listOf("a", "malware", "unread", "new").forEach { apps.install(appFacts(it)) }
            apps.install(appFacts("updated", version = 2))
            val s = scanner(this)

            s.reconcile()

            assertEquals(listOf("new", "unread", "updated"), apps.markReads.sorted())
            assertEquals("kept from the row", Watch(WatchLevel.DECLARED, WatchState.KNOWN), watch("a"))

            apps.markReads.clear()
            s.reconcile()
            s.rescore()
            assertTrue("${apps.markReads}", apps.markReads.isEmpty())

            s.scanPackages(listOf("a"), force = true)
            assertEquals("a forced scan reads it", listOf("a"), apps.markReads)
            assertEquals(Watch(null, WatchState.KNOWN), watch("a"))
        }

    /** From Google Play, with its icon: its declaration alone keeps it at medium. */
    private fun parentalControl(name: String): AppFacts =
        appFacts(name, accessibility = true)
            .copy(overlayAllowed = true, monitoring = MonitoringMark.CHILD, pairValues = values)

    /** A forced scan reads again what the app declares and its pair values: a failed read takes neither away. */
    @Test
    fun a_forced_scan_keeps_what_it_cannot_read_of_the_same_app() =
        runTest {
            answer = policyAnswer()
            val f = parentalControl("a")
            apps.install(f)
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val before = stored("a")
            assertEquals(AppVerdict.MEDIUM, before.verdict)
            assertEquals(Watch(WatchLevel.DECLARED, WatchState.KNOWN), watch("a"))

            apps.install(f.copy(monitoring = null, pairValues = null))
            s.scanPackages(listOf("a"), force = true)
            assertEquals(before, stored("a"))
            assertTrue("no alert", alerts.all { AlertPolicy.action(it.current, false) == AlertAction.None })

            // Read, it wins, whatever it says.
            val others = listOf("0c".repeat(32))
            apps.install(f.copy(monitoring = MonitoringMark.NONE, pairValues = others))
            s.scanPackages(listOf("a"), force = true)
            assertEquals(MonitoringMark.NONE to others, stored("a").run { monitoringMark to pairValues })
            assertEquals(AppVerdict.HIGH, stored("a").verdict)
        }

    @Test
    fun what_another_version_declared_is_not_kept() =
        runTest {
            val f = parentalControl("a")
            apps.install(f)
            val s = scanner(this)
            s.scanPackages(listOf("a"))

            val updated = f.summary.copy(versionCode = 2)
            apps.install(f.copy(summary = updated, monitoring = null, pairValues = null))
            s.scanPackages(listOf("a"), force = true)

            assertEquals(null to null, stored("a").run { monitoringMark to pairValues })
            assertEquals(AppVerdict.HIGH, stored("a").verdict)
        }

    /** The scanner and the details screen both compare with a row whose values could not be read now. */
    @Test
    fun values_that_cannot_be_read_change_nothing_of_the_row() {
        val facts = appFacts("a").copy(pairValues = values)
        val row = withWatch(row("a"), facts)
        assertEquals(values, row.pairValues)
        assertTrue(rescored(row, facts.copy(pairValues = null)) is Rescored.Unchanged)
        val declared = row.copy(monitoringMark = MonitoringMark.CHILD)
        assertEquals(MonitoringMark.CHILD, withWatch(declared, facts.copy(monitoring = null)).monitoringMark)
    }

    /** An app that came with the phone is not scored again: this is all that reads its declaration again. */
    @Test
    fun a_factory_app_with_an_unknown_level_is_read_once_in_each_pass() =
        runTest {
            store(hashOnlyRow("sys").copy(monitoringMark = null, watchState = WatchState.UNKNOWN))
            store(hashOnlyRow("updated"))
            apps.install(appFacts("sys", system = true).copy(monitoring = null))
            apps.install(appFacts("updated", version = 2, system = true).copy(monitoring = null))
            val s = scanner(this)

            s.reconcile()
            assertEquals(listOf("sys", "updated"), apps.markReads.sorted())
            assertTrue("${results.writes}", "watch sys" !in results.writes)
            assertEquals(Watch(null, WatchState.UNKNOWN), watch("updated"))

            apps.markReads.clear()
            apps.install(appFacts("sys", system = true).copy(monitoring = MonitoringMark.CHILD))
            apps.install(appFacts("updated", version = 2, system = true))
            s.reconcile()
            assertEquals(listOf("sys", "updated"), apps.markReads.sorted())
            assertEquals(Watch(WatchLevel.DECLARED, WatchState.KNOWN), watch("sys"))
            assertEquals(Watch(null, WatchState.KNOWN), watch("updated"))

            apps.factsCalls.clear()
            s.reconcile()
            assertTrue("known: not read any more", apps.factsCalls.isEmpty())
        }

    /** Stores the row of [hiddenAccess] first installed at 1, then scans its next version, installed at [installed]. */
    private suspend fun AppScanner.scanNext(installed: Long) {
        results.rows.clear()
        val f = hiddenAccess("a")
        apps.install(f.copy(summary = f.summary.copy(firstInstallTime = 1)))
        scanPackages(listOf("a"))
        assertEquals(AppVerdict.HIGH, stored("a").verdict)
        val next = f.summary.copy(versionCode = 2, lastUpdateTime = 20, firstInstallTime = installed)
        apps.install(f.copy(summary = next, accessibilityEnabled = null))
        scanPackages(listOf("a"))
        assertEquals(2L, stored("a").versionCode)
    }

    @Test
    fun an_update_holds_the_level_that_only_an_unread_fact_takes_away() =
        runTest {
            scanner(this).scanNext(installed = 1)
            assertEquals(Watch(WatchLevel.HIDDEN_ACCESS, WatchState.UNKNOWN), watch("a"))
            assertEquals(AppVerdict.HIGH, stored("a").verdict)
        }

    /** Uninstalled without its row going, and installed again: it may be another app with the same name. */
    @Test
    fun another_install_holds_neither_the_level_nor_the_risk() =
        runTest {
            scanner(this).scanNext(installed = 2)
            assertEquals(Watch(null, WatchState.UNKNOWN), watch("a"))
            assertTrue("${stored("a").verdict}", stored("a").verdict != AppVerdict.HIGH)
            assertTrue("ACCESSIBILITY_ACTIVE" !in stored("a").reasons)
        }

    @Test
    fun a_cancelled_pass_stops_filling_levels() =
        runTest {
            // Known malware: the re-score leaves it alone, so only the filling reads its facts.
            for (name in listOf("a", "b")) {
                store(migrated(row(name, verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList())))
                apps.install(appFacts(name))
            }
            val s = scanner(this)
            lateinit var pass: Job
            apps.beforeFacts = { pass.cancel() }
            pass = launch { s.reconcile() }
            pass.join()

            assertTrue(pass.isCancelled)
            assertEquals(listOf("a"), apps.factsCalls)
            assertEquals(WatchState.PENDING, stored("b").watchState)
        }
}
