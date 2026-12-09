// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class AppScannerQueueTest : AppScannerFixture() {
    // ---- queue, cancellation and the module switch ----

    @Test
    fun serial_queue_never_runs_two_batches_at_once() =
        runBlocking {
            val active = AtomicInteger()
            val most = AtomicInteger()
            engine.onScan = {
                most.accumulateAndGet(active.incrementAndGet(), ::maxOf)
                Thread.sleep(20)
                active.decrementAndGet()
            }
            val names = List(6) { "app$it" }
            names.forEach { apps.install(appFacts(it)) }
            val s = scanner()

            names.map { async(Dispatchers.Default) { s.scanPackages(listOf(it)) } }.awaitAll()

            assertEquals(1, most.get())
            assertEquals(6, engine.scans.size)
            assertFalse(s.progress.value.running)
        }

    @Test
    fun cancellation_between_apps_keeps_saved_results() =
        runTest {
            listOf("a", "b", "c").forEach { apps.install(appFacts(it)) }
            val s = scanner(this)
            val started = CompletableDeferred<Unit>()
            val job =
                launch {
                    started.complete(Unit)
                    s.scanPackages(listOf("a", "b", "c"))
                }
            engine.onScan = { paths -> if (paths.single().contains("/b/")) job.cancel() }
            started.await()
            job.join()

            assertTrue(job.isCancelled)
            assertEquals(setOf("a", "b"), results.rows.keys)
            assertTrue(results.rows.values.none { it.status == ScanStatus.FAILED })
            assertEquals(2, engine.scans.size)
            assertEquals(1, engine.closes)
            assertFalse(s.progress.value.running)
        }

    @Test
    fun full_scan_resumes_skipping_unchanged() =
        runTest {
            // The FULL mode is an unforced reconcile (director decisions 4, 1.2): a cut pass goes on where it stopped.
            listOf("a", "b", "c").forEach { apps.install(appFacts(it)) }
            val s = scanner(this)
            val job = launch { s.reconcile() }
            engine.onScan = { paths -> if (paths.single().contains("/b/")) job.cancel() } // «Pausar»
            job.join()
            assertEquals(setOf("a", "b"), results.rows.keys)
            assertNull("a cut pass records no reconcile", cursor.state.value.lastFullReconcileMs)
            engine.onScan = {}

            assertEquals(1, s.reconcile())

            assertEquals(
                listOf("a", "b", "c"),
                engine.scans.map { (paths, _) -> paths.single().substringAfter("/data/app/").substringBefore('/') },
            )
            assertEquals(now, cursor.state.value.lastFullReconcileMs)
        }

    @Test
    fun cancellation_inside_the_engine_is_never_stored_as_a_failure() =
        runTest {
            apps.install(appFacts("a"))
            engine.scanError = CancellationException("stopped")
            try {
                scanner(this).scanPackages(listOf("a"))
                fail("cancellation must propagate")
            } catch (_: CancellationException) {
                // expected
            }
            assertNull(results.rows["a"])
        }

    @Test
    fun disabled_module_does_nothing() =
        runTest {
            settings.state.value = Settings(appScanEnabled = false)
            apps.install(appFacts("a"))
            store(row("gone", verdict = AppVerdict.KNOWN_MALWARE))
            val s = scanner(this)

            assertEquals(0, s.scanPackages(listOf("a")))
            assertEquals(0, s.scanAll(force = true))
            assertEquals(0, s.reconcile())
            assertEquals(0, s.rematchHashes())
            assertEquals(0, s.rescore())

            assertTrue(apps.factsCalls.isEmpty())
            assertEquals(0, engine.opens)
            assertEquals(setOf("gone"), results.rows.keys)
            assertTrue(results.upserts.isEmpty())
            assertEquals(ScanCursor(), cursor.state.value)
        }

    @Test
    fun unreadable_settings_return_zero() =
        runTest {
            settings.broken = true
            apps.install(appFacts("a"))

            assertEquals(0, scanner(this).scanAll())
            assertTrue(results.rows.isEmpty())
        }

    @Test
    fun progress_reports_each_app_and_ends_idle() =
        runTest {
            listOf("a", "b").forEach { apps.install(appFacts(it)) }
            val s = scanner(this)
            val seen = mutableListOf<ScanProgress>()
            engine.onScan = { seen += s.progress.value }

            s.scanAll()

            assertEquals(listOf(ScanProgress(true, 0, 2, "a"), ScanProgress(true, 1, 2, "b")), seen)
            assertEquals(ScanProgress(false, 0, 0, null), s.progress.value)
        }
}
