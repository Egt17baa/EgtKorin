// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.app.Notification
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListsStore
import io.github.egt17baa.egtkorin.lists.OnListsChanged
import io.github.egt17baa.egtkorin.lists.Vouched
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ServiceLifecycleTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val host = FakeHost()
    private val status = FilterStatus()
    private val runner = FilterRunner(native, host, status, clock).also { it.claim() }
    private var restarts = 0

    @Test
    fun `revoke_is_never_followed_by_a_restart - even while the settings write is still pending`() =
        runBlocking {
            val settings = FakeSettings()
            runner.apply(inputs())
            val end =
                FilterTeardown(runner, settings, status) {
                    restarts++
                    true
                }

            // onRevoke, then onDestroy: both queued on the same serial dispatcher. The revoke's write of the setting
            // is on the app's command queue (fix round 1, I2) and has not run: the stale settings still say enabled.
            val revoke = launch { end.revoke() }
            val destroy = launch { end.destroyed() }
            destroy.join()
            revoke.join()

            assertEquals(0, restarts)
            assertEquals(FilterState.Off, status.state.value)
            assertTrue(settings.state.value.filterEnabled)
        }

    /**
     * Task 26 m-R1: the real service's `onRevoke` queues [FilterCommands.disableByRevoke] on the app's command queue
     * (`graph.filter`), the queue «VPN siempre activa»'s on goes through: once the queue has run what was asked
     * before a later command, the setting reads off.
     */
    @Test
    fun `on_revoke_queues_disable_by_revoke - the setting goes off through the app's command queue`() =
        runBlocking {
            val graph = (RuntimeEnvironment.getApplication() as EgtKorinApplication).graph
            graph.settings.update { it.copy(filterEnabled = true) }
            val service =
                Robolectric
                    .buildService(EgtKorinVpnService::class.java)
                    .create()
                    .get()

            service.onRevoke()
            // A command queued after the revoke runs after its write (the queue is FIFO).
            withTimeout(TIMEOUT_MS) { graph.filter.launch { }.join() }

            val stored = graph.settings.settings.first()
            assertFalse(stored.filterEnabled)
        }

    /**
     * «VPN siempre activa» and the boot receiver may both start the service: nothing changes at the second start, so
     * nobody posts the notice again after it.
     */
    @Test
    fun `a second start keeps what is known of private DNS in the notice`() {
        val app = RuntimeEnvironment.getApplication() as EgtKorinApplication
        val status = app.graph.filterStatus
        for ((bypass, text) in listOf(
            StrictPrivateDns.YES to R.string.filter_private_dns,
            StrictPrivateDns.UNKNOWN to R.string.state_failed,
        )) {
            val service = Robolectric.buildService(EgtKorinVpnService::class.java).create()
            service.startCommand(0, 1)
            // The filter is off: the first start stops by itself in the background and takes its notice down. Once it
            // has, nothing of it can take down the one of the second.
            runBlocking { withTimeout(TIMEOUT_MS) { while (!shadowOf(service.get()).isStoppedBySelf) delay(POLL_MS) } }
            // The status is another's: nothing that is left of the first start changes it.
            status.claim(Any(), FilterState.Active(emptySet()))
            status.privateDnsBypass.value = bypass

            service.startCommand(0, 2)

            val notice = shadowOf(service.get()).lastForegroundNotification
            assertEquals("$bypass", app.getString(text), notice.extras.getString(Notification.EXTRA_TEXT))
            service.destroy()
        }
    }

    /**
     * Spec Plan 5b §6 M10, third bullet: an instance asked to stop that never ends (its teardown, which would relaunch
     * a raced start, does not run) must not leave the status at Off while the user wants the filter on.
     */
    @Test
    fun `stuck_stop_reports_the_real_state - wanted on is an error, wanted off stays off`() =
        runBlocking {
            runner.apply(inputs())
            runner.stop() // the stop ran (Off, status released); onDestroy never comes
            assertEquals(FilterState.Off, status.state.value)

            assertTrue(reportStuckFilter(FakeSettings(Settings(filterEnabled = true)), status))
            assertEquals(FilterState.Error(START_REFUSED_REASON), status.state.value)

            val off = FilterStatus()
            assertFalse(reportStuckFilter(FakeSettings(Settings(filterEnabled = false)), off))
            assertEquals(FilterState.Off, off.state.value)

            // A newer instance owns the status: it knows better.
            val owned = FilterStatus()
            FilterRunner(native, FakeHost(), owned, clock).claim()
            assertFalse(reportStuckFilter(FakeSettings(Settings(filterEnabled = true)), owned))
            assertEquals(FilterState.Starting, owned.state.value)
        }

    @Test
    fun `raced_start_restarts - a stop that raced with a start brings the service back`() =
        runBlocking {
            val settings = FakeSettings()
            runner.apply(inputs())

            FilterTeardown(runner, settings, status) {
                restarts++
                true
            }.destroyed()

            assertEquals(1, restarts)
        }

    @Test
    fun `no_restart_after_error_or_with_a_newer_instance`() =
        runBlocking {
            val settings = FakeSettings()
            runner.apply(inputs())
            val newer = FilterRunner(native, FakeHost(), status, clock)
            newer.claim()

            FilterTeardown(runner, settings, status) {
                restarts++
                true
            }.destroyed()
            assertEquals(0, restarts) // the newer instance runs the filter

            newer.fail("filter failed")
            FilterTeardown(newer, settings, status) {
                restarts++
                true
            }.destroyed()
            assertEquals(0, restarts) // after an error the user turns it on again
        }

    @Test
    fun `lists_listener_registered_before_the_first_read - a switch during the read is not lost`() {
        val gen1 = ActiveLists(1, mapOf("ads" to File("/data/lists/gen-1/ads.kfl")))
        val gen2 = ActiveLists(2, mapOf("ads" to File("/data/lists/gen-2/ads.kfl")))
        var listener: OnListsChanged? = null
        val store =
            object : ListsStore {
                override fun active(): ActiveLists {
                    listener?.onListsChanged(gen2) // the updater commits gen2 right after this read
                    return gen1
                }

                override fun stageDir(): File = error("not used")

                override fun commit(
                    stage: File,
                    generatedAtUnix: Long,
                    verifiedWithKeys: String,
                    named: Set<String>?,
                    withheld: Set<String>,
                    incomplete: Set<String>?,
                    carried: Map<String, Long>,
                ): Unit = error("not used")

                override fun installedGeneratedAtUnix(): Long? = null

                override fun verifiedWithKeys(): String? = null

                override var vouched: Vouched? = null

                override fun markVerified(keys: String): Unit = error("not used")

                override fun reset(): Unit = error("not used")

                override fun pointerUnreadable(): Boolean = false

                override fun generations(): List<File> = emptyList()

                override fun repoint(
                    generation: File,
                    generatedAtUnix: Long,
                    lists: List<String>,
                    verifiedWithKeys: String,
                    named: Set<String>?,
                    withheld: Set<String>,
                    incomplete: Set<String>?,
                    carried: Map<String, Long>,
                ): Unit = error("not used")
            }

        val lists = watchLists(store::active) { listener = it }

        assertEquals(gen2, lists.value)
        listener?.onListsChanged(gen1)
        assertEquals(gen1, lists.value)
        listener?.onListsChanged(null) // the lists were dropped and nothing replaced them
        assertNull(lists.value)
    }

    @Test
    fun `survive - an Error in a loop step is logged and contained, cancellation is not`() {
        assertNull(survive("step") { throw StackOverflowError() })
        assertEquals(7, survive("step") { 7 })
        var cancelled = false
        try {
            survive("step") { throw CancellationException("stop") }
        } catch (_: CancellationException) {
            cancelled = true
        }
        assertTrue(cancelled)
    }

    private companion object {
        const val TIMEOUT_MS = 10_000L
        const val POLL_MS = 20L
    }
}
