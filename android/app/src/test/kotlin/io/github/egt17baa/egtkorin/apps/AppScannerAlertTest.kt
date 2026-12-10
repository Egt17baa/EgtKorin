// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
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

            assertEquals(2, alerts.size)
            assertEquals(Alert(null, first, true), alerts[0])
            assertEquals(first, alerts[1].previous)
            assertEquals(results.rows.getValue("a"), alerts[1].current)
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
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }, s) }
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
}
