// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.ui.apps.appRow
import io.github.egt17baa.egtkorin.ui.apps.verdictTitle
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerRescoreTest : AppScannerFixture() {
    // ---- rescore ----

    @Test
    fun rescore_raises_verdict_when_capability_turns_on() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val before = results.rows.getValue("a")
            assertEquals(AppVerdict.LOW, before.verdict)
            apps.install(appFacts("a", accessibility = true))
            now += 1_000

            assertEquals(1, s.rescore())

            assertEquals(1, engine.scans.size)
            val after = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, after.verdict)
            assertEquals(listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS"), after.reasons)
            assertEquals(before.scannedAtMs, after.scannedAtMs)
            assertEquals(Alert(before, after, false), alerts.last())
            assertEquals("no change, no write", 0, s.rescore())
            assertEquals(2, alerts.size)
        }

    @Test
    fun rescore_leaves_known_malware_failed_and_hash_only_rows() =
        runTest {
            store(row("malware", verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList()))
            store(failedRow("failed"))
            store(hashOnlyRow("sys"))
            listOf("malware", "failed").forEach { apps.install(appFacts(it, accessibility = true)) }
            apps.install(appFacts("sys", system = true, accessibility = true))
            val before = results.rows.toMap()

            assertEquals(0, scanner(this).rescore())

            assertEquals(before, results.rows.toMap())
            assertEquals(0, engine.opens)
        }

    @Test
    fun rescore_holds_a_downgrade_caused_by_an_unknown_fact() =
        runTest {
            answer = policyAnswer()
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, high.verdict)
            apps.install(appFacts("a", accessibility = null))

            // Review andc I1: the verdict and its reasons are kept, the unknown fact is marked and the row is PARTIAL.
            assertEquals(1, s.rescore())

            assertHeld(high, results.rows.getValue("a"), RiskReason.ACCESSIBILITY_ACTIVE)
            assertEquals("the kept alert is not posted again", AlertAction.None, actionNow("a"))
            assertEquals(0, s.rescore())
        }

    @Test
    fun rescore_applies_a_downgrade_with_known_facts() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", accessibility = false))

            assertEquals(1, s.rescore())

            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
            assertEquals(AppVerdict.HIGH, alerts.last().previous?.verdict)
        }

    // ---- the downgrade hold on a rescan (item B) ----

    @Test
    fun rescan_holds_a_downgrade_caused_by_an_unknown_fact() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, high.verdict)
            val updated = listOf("/data/app/a-2/base.apk")
            apps.install(appFacts("a", version = 2, paths = updated, accessibility = null))
            now += 1_000

            assertEquals(1, s.scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(2L, r.versionCode)
            assertEquals(updated.joinToString("\n"), r.pathsKey)
            assertEquals(listOf(hashOf(updated.single())), r.files.map { it.sha256 })
            assertEquals(now, r.scannedAtMs)
            assertHeld(high, r, RiskReason.ACCESSIBILITY_ACTIVE)
        }

    @Test
    fun rescan_applies_a_downgrade_with_known_facts() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", version = 2, accessibility = false))

            assertEquals(1, s.scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.LOW to LOW_REASONS, r.verdict to r.reasons)
        }

    @Test
    fun rescan_to_known_malware_is_never_held() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val updated = listOf("/data/app/a-2/base.apk")
            engine.malware += hashOf(updated.single())
            apps.install(appFacts("a", version = 2, paths = updated, accessibility = null))

            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)

            // Nor is a stored KNOWN_MALWARE kept when an update leaves the list, unknown facts or not.
            apps.install(appFacts("a", version = 3, accessibility = null))
            s.scanPackages(listOf("a"))
            // The unread accessibility could make it H1, so no level (not LOW).
            assertEquals(AppVerdict.NOT_RATED, results.rows.getValue("a").verdict)
        }

    @Test
    fun forced_rescan_holds_a_downgrade_caused_by_an_unknown_fact() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            apps.install(appFacts("a", accessibility = null))
            now += 1_000

            assertEquals(1, s.scanPackages(listOf("a"), force = true))

            assertEquals(2, engine.scans.size)
            val r = results.rows.getValue("a")
            assertEquals(now, r.scannedAtMs)
            assertHeld(high, r, RiskReason.ACCESSIBILITY_ACTIVE)
        }

    @Test
    fun rescore_applies_an_upgrade_with_unknown_facts() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", accessibility = true).copy(deviceAdminActive = null, hiddenFromLauncher = null))

            assertEquals(1, s.rescore())

            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
        }

    // ---- a reason lost to an unknown fact (15b-1) ----

    @Test
    fun rescore_holds_a_same_level_change_that_loses_a_reason_to_an_unknown_fact() =
        runTest {
            apps.install(appFacts("a", accessibility = true).copy(hiddenFromLauncher = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH to "HIDDEN_FROM_LAUNCHER", high.verdict to high.reasons.last())
            apps.install(appFacts("a", accessibility = true).copy(hiddenFromLauncher = null))

            assertEquals(0, s.rescore())

            assertEquals(high, results.rows.getValue("a"))
            assertEquals(1, alerts.size)
        }

    @Test
    fun rescore_after_a_held_same_level_change_still_holds_the_later_downgrade() =
        runTest {
            answer = policyAnswer()

            // HIGH by H1, with H3's signals (hidden, installs apps, unknown source) behind it.
            fun facts(
                accessibility: Boolean,
                hidden: Boolean?,
            ) = appFacts("a", accessibility = accessibility).copy(
                requested = setOf(SensitivePermission.SYSTEM_ALERT_WINDOW, SensitivePermission.READ_SMS, INSTALLS),
                origin = InstallOrigin.UNKNOWN,
                hiddenFromLauncher = hidden,
            )
            apps.install(facts(accessibility = true, hidden = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, high.verdict)
            assertTrue("HIDDEN_FROM_LAUNCHER" in high.reasons)

            // N1: the same level, with HIDDEN_FROM_LAUNCHER lost to an unknown fact, keeps the stored reasons...
            // (Its level is kept too, and says that it is not known any more.)
            apps.install(facts(accessibility = true, hidden = null))
            assertEquals(1, s.rescore())
            assertEquals(high.copy(watchState = WatchState.UNKNOWN), results.rows.getValue("a"))
            assertEquals(0, s.rescore())

            // ...so the later downgrade (accessibility off, H3 still unknown) still sees the reason it would lose.
            // (Review andc I1: the unknown fact that could raise it again is marked, and the row is PARTIAL.)
            apps.install(facts(accessibility = false, hidden = null))
            assertEquals(1, s.rescore())

            assertHeld(high, results.rows.getValue("a"), RiskReason.HIDDEN_FROM_LAUNCHER)
            assertEquals("the kept alert is not posted again", AlertAction.None, actionNow("a"))
            assertEquals(0, s.rescore())
        }

    @Test
    fun rescan_holds_a_same_level_change_that_loses_a_reason_to_an_unknown_fact() =
        runTest {
            apps.install(appFacts("a", accessibility = true).copy(hiddenFromLauncher = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH to "HIDDEN_FROM_LAUNCHER", high.verdict to high.reasons.last())
            val updated = listOf("/data/app/a-2/base.apk")
            apps.install(
                appFacts("a", version = 2, paths = updated, accessibility = true).copy(hiddenFromLauncher = null),
            )
            now += 1_000

            assertEquals(1, s.scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(2L, r.versionCode)
            assertEquals(updated.joinToString("\n"), r.pathsKey)
            assertEquals(listOf(hashOf(updated.single())), r.files.map { it.sha256 })
            assertEquals(now, r.scannedAtMs)
            assertEquals(high.verdict to high.reasons, r.verdict to r.reasons)
        }

    @Test
    fun rescore_applies_a_downgrade_when_only_an_unrelated_capability_is_unknown() =
        runTest {
            apps.install(deviceAdminFacts("a", version = 1, active = true, listeners = false))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
            apps.install(deviceAdminFacts("a", version = 1, active = false, listeners = null))

            assertEquals(1, s.rescore())

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.MEDIUM, r.verdict)
            val reasons = listOf("OVERLAY", "UNKNOWN_SOURCE", "SMS", "ACCESSIBILITY_DECLARED", "DEVICE_ADMIN_DECLARED")
            assertEquals(reasons, r.reasons)
        }

    @Test
    fun rescan_applies_a_downgrade_when_only_an_unrelated_capability_is_unknown() =
        runTest {
            apps.install(deviceAdminFacts("a", version = 1, active = true, listeners = false))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
            apps.install(deviceAdminFacts("a", version = 2, active = false, listeners = null))

            assertEquals(1, s.scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(2L to AppVerdict.MEDIUM, r.versionCode to r.verdict)
            assertFalse("DEVICE_ADMIN_ACTIVE" in r.reasons)
        }

    @Test
    fun overlay_still_requested_is_not_lost_when_appops_is_unknown() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
            // AppOps will not say; the overlay is still asked for, so OVERLAY stays and holds nothing by itself.
            apps.install(appFacts("a", accessibility = false).copy(overlayAllowed = null))

            assertEquals(1, s.rescore())

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.LOW to LOW_REASONS, r.verdict to r.reasons)
        }

    @Test
    fun rescore_writes_a_same_level_change_with_every_fact_known() =
        runTest {
            apps.install(appFacts("a", accessibility = true).copy(hiddenFromLauncher = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", accessibility = true).copy(hiddenFromLauncher = false))

            assertEquals(1, s.rescore())

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH to listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS"), r.verdict to r.reasons)
            assertEquals(2, alerts.size)
        }

    @Test
    fun rescore_applies_an_upgrade_from_medium_to_high_that_loses_a_reason_to_an_unknown_fact() =
        runTest {
            // MEDIUM by M3 (overlay, unknown source), hidden from the launcher too.
            val medium =
                appFacts("a").copy(origin = InstallOrigin.UNKNOWN, installerPackage = null, hiddenFromLauncher = true)
            apps.install(medium)
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.MEDIUM, results.rows.getValue("a").verdict)
            assertTrue("HIDDEN_FROM_LAUNCHER" in results.rows.getValue("a").reasons)
            // Accessibility on scores HIGH by H1, while HIDDEN_FROM_LAUNCHER is lost to an unknown fact.
            apps.install(medium.copy(accessibilityEnabled = true, hiddenFromLauncher = null))

            assertEquals(1, s.rescore())

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertFalse("HIDDEN_FROM_LAUNCHER" in r.reasons)
            val alert = alerts.last()
            assertEquals(AppVerdict.MEDIUM to AppVerdict.HIGH, alert.previous?.verdict to alert.current.verdict)
        }

    @Test
    fun rescore_applies_an_upgrade_from_low_to_medium_that_loses_a_reason_to_an_unknown_fact() =
        runTest {
            // LOW: hidden from the launcher, from a known store.
            val low = appFacts("a").copy(hiddenFromLauncher = true)
            apps.install(low)
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
            assertTrue("HIDDEN_FROM_LAUNCHER" in results.rows.getValue("a").reasons)
            // An unknown source scores MEDIUM by M3, while HIDDEN_FROM_LAUNCHER is lost to an unknown fact.
            apps.install(low.copy(origin = InstallOrigin.UNKNOWN, installerPackage = null, hiddenFromLauncher = null))

            assertEquals(1, s.rescore())

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.MEDIUM, r.verdict)
            assertFalse("HIDDEN_FROM_LAUNCHER" in r.reasons)
        }

    @Test
    fun rescore_holds_a_downgrade_that_loses_a_reason_to_each_unknown_fact() =
        runTest {
            val unknown = InstallOrigin.UNKNOWN
            // Package name -> its facts, scoring HIGH or MEDIUM when [on] is true; with null, the one fact behind a
            // reason is unknown and the score is lower.
            val cases: Map<String, (AppFacts, Boolean?) -> AppFacts> =
                mapOf(
                    "accessibility" to { f, on -> f.copy(accessibilityEnabled = on) },
                    "admin" to { f, on -> f.copy(deviceAdminActive = on) },
                    "listener" to { f, on -> f.copy(notificationListenerEnabled = on) },
                    "overlay" to { f, on ->
                        f.copy(requested = setOf(SensitivePermission.READ_SMS), origin = unknown, overlayAllowed = on)
                    },
                    "hidden" to { f, on ->
                        f.copy(requested = f.requested + INSTALLS, origin = unknown, hiddenFromLauncher = on)
                    },
                    "source" to { f, on -> f.copy(origin = if (on == true) unknown else InstallOrigin.UNREADABLE) },
                )
            cases.forEach { (name, facts) -> apps.install(facts(appFacts(name), true)) }
            val s = scanner(this)
            s.scanPackages(cases.keys)
            val before = cases.keys.associateWith { results.rows.getValue(it) }
            before.forEach { (name, r) -> assertTrue(name, r.verdict in setOf(AppVerdict.HIGH, AppVerdict.MEDIUM)) }
            cases.forEach { (name, facts) -> apps.install(facts(appFacts(name), null)) }

            s.rescore()

            // Review andc I1: each verdict and its reasons are kept; a row with an unknown fact marked is PARTIAL.
            before.forEach { (name, r) ->
                val now = results.rows.getValue(name)
                assertEquals(name, r.verdict to r.reasons, now.verdict to verdictReasons(now))
                val partial = unknownFacts(now.reasons).isNotEmpty()
                assertEquals(name, if (partial) ScanStatus.PARTIAL else r.status, now.status)
            }
            assertEquals(0, s.rescore())
        }

    @Test
    fun rescore_never_turns_partial_into_complete() =
        runTest {
            store(row("a", status = ScanStatus.PARTIAL))
            apps.install(appFacts("a", accessibility = true))

            assertEquals(1, scanner(this).rescore())

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.HIGH, r.status to r.verdict)
        }

    @Test
    fun rematch_rescans_a_row_whose_files_cell_was_corrupt() =
        runTest {
            store(row("a", files = emptyList(), hashesListAt = 90))
            apps.install(appFacts("a"))

            scanner(this).rematchHashes()

            assertEquals(1, engine.scans.size)
            assertEquals(
                1,
                results.rows
                    .getValue("a")
                    .files.size,
            )
        }

    @Test
    fun trust_lookup_failure_still_alerts_untrusted() =
        runTest {
            apps.install(appFacts("a"))
            trusted.failGet = true

            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun rescore_drops_uninstalled_app() =
        runTest {
            store(row("gone"))

            assertEquals(0, scanner(this).rescore(listOf("gone")))

            assertNull(results.rows["gone"])
            assertEquals(0, engine.opens)
        }

    @Test
    fun rescore_keeps_row_when_facts_fail_or_app_changed() =
        runTest {
            val broken = row("broken", verdict = AppVerdict.LOW)
            val updated = row("updated", verdict = AppVerdict.LOW)
            store(broken)
            store(updated)
            apps.throwing["broken"] = IllegalStateException("package manager died")
            apps.install(appFacts("updated", version = 2, accessibility = true))

            assertEquals(0, scanner(this).rescore())

            assertEquals(broken, results.rows["broken"])
            assertEquals(updated, results.rows["updated"])
        }

    @Test
    fun reconcile_ends_with_rescore() =
        runTest {
            store(row("a"))
            apps.install(appFacts("a", accessibility = true))

            assertEquals(1, scanner(this).reconcile())

            assertTrue(engine.scans.isEmpty())
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
        }

    /** HIGH by H2 when the device admin is [active]; [listeners]: the notification listener read. */
    private fun deviceAdminFacts(
        name: String,
        version: Long,
        active: Boolean,
        listeners: Boolean?,
    ) = appFacts(name, version = version).copy(
        declaresDeviceAdmin = true,
        deviceAdminActive = active,
        notificationListenerEnabled = listeners,
        origin = InstallOrigin.UNKNOWN,
        installerPackage = null,
    )

    private companion object {
        val INSTALLS = SensitivePermission.REQUEST_INSTALL_PACKAGES
    }

    /**
     * Review andc I1 (the exact trace): a stored COMPLETE LOW whose only reason is ACCESSIBILITY_ACTIVE. The app then
     * gets the overlay and SMS, and the accessibility read fails: the known facts are LOW, the unknown fact would make
     * it H1. No level is stored: the row carries the unknown mark and is no longer COMPLETE.
     */
    @Test
    fun rescore_hold_keeps_the_unknown_mark_and_is_not_complete() =
        runTest {
            val quiet = appFacts("a", accessibility = true).copy(requested = emptySet(), granted = emptySet())
            apps.install(quiet.copy(overlayAllowed = false))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val low = results.rows.getValue("a")
            assertEquals(ScanStatus.COMPLETE to AppVerdict.LOW, low.status to low.verdict)
            assertEquals(listOf("ACCESSIBILITY_ACTIVE"), low.reasons)

            apps.install(appFacts("a", accessibility = null))
            s.rescore()

            val r = results.rows.getValue("a")
            assertTrue(r.status != ScanStatus.COMPLETE)
            assertEquals(listOf(RiskReason.ACCESSIBILITY_ACTIVE), unknownFacts(r.reasons))
            // The hold keeps HIGH and MEDIUM; a stored LOW is never kept as a level.
            assertEquals("no level is kept", AppVerdict.NOT_RATED, r.verdict)
            assertTrue(verdictTitle(appRow(r, null)) != R.string.apps_risk_low)
            assertEquals("the second re-score writes nothing", 0, s.rescore())
        }

    private fun actionNow(name: String): AlertAction = AlertPolicy.action(results.rows.getValue(name), trusted = false)

    private fun verdictReasons(r: AppScanResultEntity): List<String> = r.reasons.filterNot { it.startsWith("?") }

    /** [now] kept [stored]'s verdict and reasons, marks [unknown] as unknown, and is not complete (review andc I1). */
    private fun assertHeld(
        stored: AppScanResultEntity,
        now: AppScanResultEntity,
        vararg unknown: RiskReason,
    ) {
        assertEquals(stored.verdict to stored.reasons, now.verdict to verdictReasons(now))
        assertEquals(unknown.toList(), unknownFacts(now.reasons))
        assertEquals(ScanStatus.PARTIAL, now.status)
    }
}
