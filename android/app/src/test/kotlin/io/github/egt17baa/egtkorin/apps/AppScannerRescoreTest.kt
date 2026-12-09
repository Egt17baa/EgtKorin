// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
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
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, high.verdict)
            apps.install(appFacts("a", accessibility = null))

            assertEquals(0, s.rescore())

            assertEquals(high, results.rows.getValue("a"))
            assertEquals(1, alerts.size)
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

    // ---- the downgrade hold on a rescan (director decisions 4, item B) ----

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
            assertEquals(ScanStatus.COMPLETE, r.status)
            assertEquals(high.verdict to high.reasons, r.verdict to r.reasons)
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
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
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
            assertEquals(high.verdict to high.reasons, r.verdict to r.reasons)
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
}
