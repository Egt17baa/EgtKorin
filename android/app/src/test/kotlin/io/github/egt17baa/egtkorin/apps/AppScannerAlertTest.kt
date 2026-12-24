// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.coroutines.cancellation.CancellationException

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerAlertTest : AppScannerFixture() {
    // ---- trust and alerts ----

    @Test
    fun alert_sink_gets_previous_and_trust() =
        runTest {
            trusted.rows["a"] = TrustedAppEntity("a", "sig-1", 1)
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val first = results.rows.getValue("a")
            apps.install(appFacts("a", version = 2, accessibility = true))
            s.scanPackages(listOf("a"))

            // Step 1's row is the one alerted (HASHED); step 2 tells the sink nothing (Plan 5b Task 6).
            assertEquals(2, alerts.size)
            assertEquals(Alert(null, first.copy(status = ScanStatus.HASHED), true), alerts[0])
            assertEquals(first, alerts[1].previous)
            assertEquals(results.rows.getValue("a").copy(status = ScanStatus.HASHED), alerts[1].current)
            assertTrue(alerts[1].trusted)
        }

    @Test
    fun trust_lost_when_signer_changes() =
        runTest {
            trusted.rows["a"] = TrustedAppEntity("a", "sig-1", 1)
            apps.install(appFacts("a", signing = "sig-2"))
            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun missing_trust_row_is_untrusted() =
        runTest {
            apps.install(appFacts("a"))
            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun null_signing_digest_is_untrusted() =
        runTest {
            trusted.rows["a"] = TrustedAppEntity("a", "sig-1", 1)
            apps.install(appFacts("a", signing = null))
            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun alert_sink_exception_is_contained() =
        runTest {
            apps.install(appFacts("a"))
            apps.install(appFacts("b"))
            alertError = IllegalStateException("notification refused")

            assertEquals(2, scanner(this).scanAll())

            assertNotNull(results.rows["a"])
            assertNotNull(results.rows["b"])
        }

    @Test
    fun deleted_row_tells_the_alert_sink() =
        runTest {
            // An uninstall found by a pass.
            apps.install(appFacts("kept"))
            store(row("kept"))
            store(row("gone", verdict = AppVerdict.KNOWN_MALWARE))
            val s = scanner(this)
            s.reconcile()
            assertEquals(listOf("gone"), removed)

            // A `Removed` event.
            store(row("later", verdict = AppVerdict.HIGH))
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }) { s } }
            runCurrent()
            flow.emit(PackageEvent.Removed("later"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()
            assertEquals(listOf("gone", "later"), removed)
            assertNull(results.rows["later"])

            // A sink that throws is contained: every name is still deleted and the call returns.
            repeat(3) { store(row("x$it")) }
            alertError = IllegalStateException("notification refused")
            assertEquals(0, s.reconcile())
            assertEquals(setOf("kept"), results.rows.keys)
        }
    // ---- a cancellation during a write (R1-1) ----

    /** Runs [call] in a job, cancels it while [gate] holds it, then opens [gate]: what was stored and told stays. */
    private fun TestScope.cancelAt(
        gate: CompletableDeferred<Unit>,
        call: suspend () -> Unit,
    ) {
        val job = launch { call() }
        runCurrent()
        assertTrue("the call is held at the gate", job.isActive)
        job.cancel(CancellationException("Pausar"))
        gate.complete(Unit)
        runCurrent()
        assertTrue(job.isCancelled)
    }

    @Test
    fun a_cancel_during_the_row_write_still_tells_the_sink() =
        runTest {
            apps.install(appFacts("a"))
            engine.malware += hashOf("/data/app/a/base.apk")
            val gate = CompletableDeferred<Unit>()
            results.afterUpsert = { gate.await() }
            val s = scanner(this)

            cancelAt(gate) { s.scanPackages(listOf("a")) }

            val stored = results.rows.getValue("a")
            assertEquals(AppVerdict.KNOWN_MALWARE, stored.verdict)
            assertEquals(listOf(Alert(null, stored, false)), alerts)
        }

    @Test
    fun a_cancel_during_the_trust_read_stores_nothing() =
        runTest {
            apps.install(appFacts("a"))
            engine.malware += hashOf("/data/app/a/base.apk")
            val gate = CompletableDeferred<Unit>()
            trusted.beforeGet = { gate.await() }
            val s = scanner(this)

            cancelAt(gate) { s.scanPackages(listOf("a")) }

            assertTrue(results.upserts.isEmpty())
            assertNull(results.rows["a"])
            assertTrue(alerts.isEmpty())
        }

    @Test
    fun a_cancel_during_the_delete_of_a_gone_app_still_tells_the_sink() =
        runTest {
            store(row("gone", verdict = AppVerdict.KNOWN_MALWARE))
            val gate = CompletableDeferred<Unit>()
            results.afterDelete = { gate.await() }
            val s = scanner(this)

            cancelAt(gate) { s.scanPackages(listOf("gone")) }

            assertNull(results.rows["gone"])
            assertEquals(listOf("gone"), removed)
        }

    @Test
    fun a_cancel_during_the_delete_of_a_pass_still_tells_the_sink() =
        runTest {
            apps.install(appFacts("kept", version = 2))
            store(row("kept"))
            store(row("gone", verdict = AppVerdict.KNOWN_MALWARE))
            val gate = CompletableDeferred<Unit>()
            results.afterDelete = { gate.await() }
            val s = scanner(this)

            cancelAt(gate) { s.reconcile() }

            assertNull(results.rows["gone"])
            assertEquals(listOf("gone"), removed)
            // Cancellation is still checked before the next app: the changed "kept" was not scanned.
            assertTrue(engine.scans.isEmpty())
            assertTrue(results.upserts.isEmpty())
        }

    // ---- the stored mark (Plan 5b Task 5, spec §5.2 points 3, 5, 6) ----

    private val base = "/data/app/a/base.apk"

    @Test
    fun mark_written_only_after_post() =
        runTest {
            apps.install(appFacts("a"))
            engine.malware += hashOf(base)
            val policy = policyAnswer()
            var storedAtPublish: AppScanResultEntity? = null
            answer = { row, trusted ->
                storedAtPublish = results.rows[row.packageName]
                policy(row, trusted)
            }

            scanner(this).scanPackages(listOf("a"))

            // (1) the row, unmarked; (2) the publish found it stored; (3) the mark of what was posted.
            assertEquals(AppVerdict.KNOWN_MALWARE, storedAtPublish?.verdict)
            assertNull(storedAtPublish?.alertedKind)
            assertEquals(listOf("upsert a", "mark a KNOWN_MALWARE", "trackers a"), results.writes)
            assertEquals("KNOWN_MALWARE", results.rows.getValue("a").alertedKind)

            // A sink that did nothing, or failed, writes no mark.
            results.writes.clear()
            apps.install(appFacts("b"))
            engine.malware += hashOf("/data/app/b/base.apk")
            alertError = IllegalStateException("notification refused")
            scanner(this).scanPackages(listOf("b"))
            // The tracker step still runs, and its partial write never sets a mark.
            assertEquals(listOf("upsert b", "trackers b"), results.writes)
            assertNull(results.rows.getValue("b").alertedKind)
        }

    @Test
    fun no_permission_leaves_mark_null() =
        runTest {
            apps.install(appFacts("a"))
            engine.malware += hashOf(base)
            var allowed = false
            val policy = policyAnswer { allowed }
            val answers = mutableListOf<Published>()
            answer = { row, trusted -> policy(row, trusted).also { answers += it } }
            val s = scanner(this)

            s.scanPackages(listOf("a"))
            assertEquals(listOf(Published.NOT_PERMITTED), answers)
            assertEquals(listOf("upsert a", "trackers a"), results.writes)
            assertNull(results.rows.getValue("a").alertedKind)

            // The same verdict written again once allowed is posted then: it was never marked.
            allowed = true
            s.scanPackages(listOf("a"), force = true)
            assertEquals(listOf(Published.NOT_PERMITTED, Published.POSTED), answers)
            assertEquals("KNOWN_MALWARE", results.rows.getValue("a").alertedKind)
        }

    @Test
    fun removed_app_alert_cancelled_before_row_delete() =
        runTest {
            sink =
                object : AppAlertSink {
                    override fun publish(
                        row: AppScanResultEntity,
                        trusted: Boolean,
                    ) = Published.NOTHING

                    override fun retire(packageName: String) {
                        results.writes += "retire $packageName"
                    }
                }
            // An uninstall found by a pass.
            apps.install(appFacts("kept"))
            store(row("kept"))
            store(row("gone", verdict = AppVerdict.KNOWN_MALWARE).copy(alertedKind = "KNOWN_MALWARE"))
            val s = scanner(this)
            s.reconcile()
            assertEquals(listOf("retire gone", "delete gone"), results.writes)

            // An app found gone by a single scan.
            results.writes.clear()
            store(row("later", verdict = AppVerdict.HIGH).copy(alertedKind = "HIGH_RISK"))
            s.scanPackages(listOf("later"))
            assertEquals(listOf("retire later", "delete later"), results.writes)
        }

    @Test
    fun new_known_hash_resets_mark_and_alerts_again() =
        runTest {
            val split = "/data/app/a/split.apk"
            store(
                row(
                    "a",
                    verdict = AppVerdict.KNOWN_MALWARE,
                    files = listOf(ScannedFile("base.apk", hashOf(base), true, null)),
                ).copy(alertedKind = "KNOWN_MALWARE"),
            )
            engine.malware += listOf(hashOf(base), hashOf(split))
            answer = policyAnswer()
            val s = scanner(this)

            // The same known set again: the mark is carried, nothing is posted.
            apps.install(appFacts("a"))
            s.scanPackages(listOf("a"), force = true)
            assertEquals("KNOWN_MALWARE", alerts.last().current.alertedKind)
            assertEquals(listOf("upsert a", "trackers a"), results.writes)

            // A new known hash (an update adds a known split): the mark is cleared, posted and written again.
            results.writes.clear()
            apps.install(appFacts("a", version = 2, paths = listOf(base, split)))
            s.scanPackages(listOf("a"))
            assertNull(alerts.last().current.alertedKind)
            assertEquals(listOf("upsert a", "mark a KNOWN_MALWARE", "trackers a"), results.writes)
        }

    /**
     * Audit I2: an app uninstalled while its row stayed (the VPN off, an event dropped) and installed again (a
     * dropper's «update») is another install: its known match is alerted afresh, never covered by the old mark.
     */
    @Test
    fun a_reinstalled_known_match_is_alerted_again() =
        runTest {
            val known = listOf(ScannedFile("base.apk", hashOf(base), true, null))
            store(
                row("a", verdict = AppVerdict.KNOWN_MALWARE, files = known)
                    .copy(alertedKind = "KNOWN_MALWARE", firstInstallTime = 1),
            )
            engine.malware += hashOf(base)
            answer = policyAnswer()

            apps.install(appFacts("a", updated = 20, firstInstall = 2))
            scanner(this).scanPackages(listOf("a"))

            assertEquals(listOf("upsert a", "mark a KNOWN_MALWARE", "trackers a"), results.writes)
            assertEquals(2L, results.rows.getValue("a").firstInstallTime)
        }

    /** Audit I2: the same for a high risk with the same signer. */
    @Test
    fun a_reinstalled_high_risk_with_the_same_signer_is_alerted_again() =
        runTest {
            apps.install(appFacts("a", accessibility = true, firstInstall = 1))
            answer = policyAnswer()
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(listOf("upsert a", "mark a HIGH_RISK", "trackers a"), results.writes)

            // Control: an update of the same install carries the mark.
            results.writes.clear()
            apps.install(appFacts("a", updated = 20, accessibility = true, firstInstall = 1))
            s.scanPackages(listOf("a"))
            assertEquals(listOf("upsert a", "trackers a"), results.writes)

            // Installed again (the same signer): posted again.
            results.writes.clear()
            apps.install(appFacts("a", updated = 30, accessibility = true, firstInstall = 2))
            s.scanPackages(listOf("a"))
            assertEquals(listOf("upsert a", "mark a HIGH_RISK", "trackers a"), results.writes)
        }

    @Test
    fun signer_change_resets_mark() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            answer = policyAnswer()
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
            assertEquals(listOf("upsert a", "mark a HIGH_RISK", "trackers a"), results.writes)

            // An update with the same signer: still high, the mark is carried, nothing is posted.
            results.writes.clear()
            apps.install(appFacts("a", version = 2, accessibility = true))
            s.scanPackages(listOf("a"))
            assertEquals("HIGH_RISK", alerts.last().current.alertedKind)
            assertEquals(listOf("upsert a", "trackers a"), results.writes)

            // Another signer (a repackaged app): the mark is cleared and the alert posted again.
            results.writes.clear()
            apps.install(appFacts("a", version = 3, signing = "sig-2", accessibility = true))
            s.scanPackages(listOf("a"))
            assertNull(alerts.last().current.alertedKind)
            assertEquals(listOf("upsert a", "mark a HIGH_RISK", "trackers a"), results.writes)
        }

    @Test
    fun retired_alert_clears_mark() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            answer = policyAnswer()
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals("HIGH_RISK", results.rows.getValue("a").alertedKind)

            // An update that is no longer high risk: the stored mark is carried, retired, then cleared.
            results.writes.clear()
            apps.install(appFacts("a", version = 2, accessibility = false))
            s.scanPackages(listOf("a"))
            assertEquals("HIGH_RISK", alerts.last().current.alertedKind)
            assertEquals(listOf("upsert a", "mark a null", "trackers a"), results.writes)
            assertNull(results.rows.getValue("a").alertedKind)
        }

    /** An [AlertPort] with no active notification (the sweep's orphan step finds nothing). */
    private val noNotifications =
        object : AlertPort {
            override fun notify(
                tag: String?,
                id: Int,
                notification: Notification,
            ) = error("the sweep posts through the sink")

            override fun cancel(
                tag: String?,
                id: Int,
            ) = error("the sweep retires through the sink")

            override fun active(): List<StatusBarNotification> = emptyList()
        }

    @Test
    fun sweep_runs_at_pass_start() =
        runTest {
            val policy = policyAnswer()
            answer = { row, trusted ->
                events += "publish ${row.packageName}"
                policy(row, trusted)
            }
            sweeper = AlertSweeper(listOf(AppAlertLedger(results, trusted, recordingSink)), noNotifications) { true }
            apps.install(appFacts("k"))
            val s = scanner(this)
            val calls: List<suspend () -> Unit> =
                listOf(
                    { s.scanPackages(listOf("other")) },
                    { s.scanAll() },
                    { s.reconcile() },
                    { s.rematchHashes() },
                    { s.rescore(null) },
                )
            for ((i, call) in calls.withIndex()) {
                // A match stored by a process that died before posting it.
                store(row("k", verdict = AppVerdict.KNOWN_MALWARE))
                events.clear()

                call()

                assertEquals("call $i", "KNOWN_MALWARE", results.rows.getValue("k").alertedKind)
                assertEquals("call $i: swept first", "publish k", events.first())
            }

            // With the module off a call touches nothing, the sweep included.
            store(row("k", verdict = AppVerdict.KNOWN_MALWARE))
            settings.state.value = settings.state.value.copy(appScanEnabled = false)
            s.scanAll()
            assertNull(results.rows.getValue("k").alertedKind)
        }

    @Test
    fun a_sweep_between_read_and_write_is_not_posted_twice() =
        runTest {
            val policy = policyAnswer()
            val answers = mutableListOf<Pair<String, Published>>()
            answer = { row, trusted -> policy(row, trusted).also { answers += row.packageName to it } }
            // Another coroutine's sweep (start-up, a granted permission): not the scanner's own.
            val sweep = AlertSweeper(listOf(AppAlertLedger(results, trusted, recordingSink)), noNotifications) { true }
            apps.install(appFacts("a"))
            engine.malware += hashOf(base)
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(listOf("a" to Published.POSTED), answers)

            // Unmarked again (not permitted then); a sweep runs after the scanner read the row, before its write.
            results.setAlerted("a", null)
            var swept = false
            trusted.beforeGet = {
                if (!swept) {
                    swept = true
                    sweep.sweep(SweepReason.PERMISSION_GRANTED)
                }
            }
            s.scanPackages(listOf("a"), force = true)

            // Posted once, by the sweep: the write carried the mark the sweep had just stored.
            assertEquals(listOf("a" to Published.POSTED, "a" to Published.POSTED, "a" to Published.NOTHING), answers)
            assertEquals("KNOWN_MALWARE", results.rows.getValue("a").alertedKind)
        }

    @Test
    fun a_sweep_waits_for_a_write_on_the_same_sweeper() =
        runTest {
            val policy = policyAnswer()
            val answers = mutableListOf<Published>()
            answer = { row, trusted -> policy(row, trusted).also { answers += it } }
            // The scanner's own sweeper: one lock for its writes and every sweep.
            val sweep = AlertSweeper(listOf(AppAlertLedger(results, trusted, recordingSink)), noNotifications) { true }
            sweeper = sweep
            apps.install(appFacts("a"))
            engine.malware += hashOf(base)
            val gate = CompletableDeferred<Unit>()
            results.afterUpsert = { gate.await() }
            val s = scanner(this)

            // The write holds the row stored and unmarked; a sweep started now must wait for its publish and mark.
            val write = launch { s.scanPackages(listOf("a")) }
            val swept =
                try {
                    runCurrent()
                    assertNull(results.rows.getValue("a").alertedKind)
                    async { sweep.sweep(SweepReason.PERMISSION_GRANTED) }.also {
                        runCurrent()
                        assertTrue("the sweep waits for the write", it.isActive)
                        assertTrue(answers.isEmpty())
                    }
                } finally {
                    // The write waits in NonCancellable: open the gate even when an assertion fails, or the test hangs.
                    gate.complete(Unit)
                }
            write.join()

            assertEquals(0, swept.await())
            assertEquals(listOf(Published.POSTED), answers)
            assertEquals("KNOWN_MALWARE", results.rows.getValue("a").alertedKind)
        }
}
