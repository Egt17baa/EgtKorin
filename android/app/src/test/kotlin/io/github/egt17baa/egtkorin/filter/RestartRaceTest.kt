// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import kotlin.concurrent.thread

/**
 * Quick toggles against Android's lifecycle for a VpnService, reduced to what the restart race depends
 * on: a service is destroyed only once it is neither started nor bound, and the VPN binding ends some time
 * after the tunnel closes. As in `ActiveServices`, Android numbers every start request when it accepts it
 * and delivers it to `onStartCommand` later (on the app's main thread); `stopSelf(startId)` stops only if
 * no newer start was accepted, plain `stopSelf()` always; and a service brought down while a
 * `startForegroundService()` still waits for its `startForeground()` crashes the app. Each instance wires
 * [ServiceStarts], [FilterRunner] and [FilterTeardown] the way `EgtKorinVpnService` does, and every settings
 * write goes through one [SerialCommands] queue as in `FilterController`. Whatever the interleaving, the
 * last request wins: on ends Active, off ends Off, and the app never crashes.
 */
class RestartRaceTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val status = FilterStatus()
    private val settings = FakeSettings(Settings(filterEnabled = false))

    /**
     * [atOnce]: each request is written before the next one is made, so the filter never sees the one in
     * between. Default: the filter may run between two requests, as it may in production.
     */
    private inner class Android(
        val scope: CoroutineScope,
        atOnce: Boolean = false,
    ) {
        /**
         * FilterController's queue: the user's and the system's requests, in the order they were made. On the
         * test's thread but not its child, so the test does not wait for the endless queue loop to end.
         */
        val commands =
            if (atOnce) {
                SerialCommands(CoroutineScope(Dispatchers.Unconfined + Job()))
            } else {
                SerialCommands(CoroutineScope(scope.coroutineContext.minusKey(Job) + Job()))
            }

        var instance: Instance? = null
        var created = 0
        var started = false

        /** Android refuses to start the service (say, a background start it does not allow). */
        var refuseStarts = false

        /** What the teardown's relaunch does: a start request, refused or not. */
        fun relaunch(): Boolean {
            if (refuseStarts) return false
            startService()
            return true
        }

        /** The last start id Android gave out for the current service record (`ServiceRecord.lastStartId`). */
        var lastStartId = 0

        /** A `startForegroundService()` Android accepted whose `startForeground()` has not come yet. */
        var fgRequired = false

        /** Accepted start requests (id, from the system) not yet delivered to `onStartCommand`. */
        val pending = ArrayDeque<Pair<Int, Boolean>>()

        /** What Android did to the app: `ForegroundServiceDidNotStartInTimeException`. */
        var crash: String? = null

        /** Runs once, just before the next stop request reaches Android: a start that lands in that window. */
        var beforeStop: (() -> Unit)? = null

        /** A start request, delivered at once (the main thread is idle). */
        fun startService(fromSystem: Boolean = false) {
            requestStart(fromSystem)
            deliverStarts()
        }

        /** `startForegroundService()` as Android accepts it: started, numbered, foreground required. */
        fun requestStart(fromSystem: Boolean = false) {
            if (instance == null) {
                instance = Instance(this)
                created++
            }
            started = true
            fgRequired = true
            pending.addLast(++lastStartId to fromSystem)
        }

        /** The main thread runs the `onStartCommand` calls Android sent. */
        fun deliverStarts() {
            while (pending.isNotEmpty()) {
                val (id, fromSystem) = pending.removeFirst()
                val i = instance ?: return
                i.onStartCommand(fromSystem, id)
            }
        }

        fun startForeground() {
            fgRequired = false
        }

        /** `Service.stopSelf(startId)`: -1 (plain `stopSelf()`) stops at once; an id only if it is the last start. */
        fun stopSelf(startId: Int = -1): Boolean {
            beforeStop?.let {
                beforeStop = null
                it()
            }
            if (startId >= 0 && startId != lastStartId) return false
            started = false
            destroyIfDone()
            return true
        }

        /** Android drops the VPN binding of a closed tunnel, later than the close itself. */
        fun unbind() {
            instance?.bound = false
            destroyIfDone()
        }

        private fun destroyIfDone() {
            val i = instance ?: return
            if (started || i.bound) return
            // ActiveServices.bringDownServiceLocked: SERVICE_FOREGROUND_CRASH_MSG, the app process dies.
            if (fgRequired) crash = "Context.startForegroundService() did not then call Service.startForeground()"
            fgRequired = false
            pending.clear()
            lastStartId = 0 // the next start creates a new service record
            instance = null
            i.onDestroy()
        }
    }

    private inner class Instance(
        private val android: Android,
    ) {
        val fake = FakeHost()
        var bound = false
        private val starts = ServiceStarts()
        private val host =
            object : FilterHost by fake {
                override fun openTunFd(): Int? = fake.openTunFd()?.also { bound = true }

                override fun shutdown() = this@Instance.shutdown()
            }
        val runner = FilterRunner(native, host, status, clock)
        private val end = FilterTeardown(runner, settings, status) { android.relaunch() }
        private var job: Job? = null

        fun onStartCommand(
            fromSystem: Boolean,
            startId: Int,
        ) {
            android.startForeground() // enterForeground(), first thing
            if (fromSystem) end.systemStarting()
            val enable =
                if (fromSystem) android.commands.submit { settings.update { it.copy(filterEnabled = true) } } else null
            when (starts.onStart(fromSystem, startId)) {
                ServiceStarts.Start.RUN -> {
                    runner.claim()
                    job =
                        android.scope.launch {
                            enable?.join()
                            runner.follow(settings.state.map { inputs(settings = it) })
                            shutdown()
                        }
                }

                ServiceStarts.Start.ENABLE -> {}

                ServiceStarts.Start.NONE -> {
                    end.startArrived(fromSystem, enable)
                }

                ServiceStarts.Start.STOP_AFTER_TEARDOWN -> {
                    end.startArrived(fromSystem, enable)
                    android.stopSelf(startId)
                }
            }
        }

        fun shutdown() {
            starts.shutdown()?.let { android.stopSelf(it) }
        }

        /**
         * As `EgtKorinVpnService.onRevoke`: no restart after it, the setting's write on the app's command queue (in
         * order with the system's writes, fix round 1 I2), the revoke step queued, then the stop.
         */
        fun onRevoke() {
            end.markRevoked()
            android.commands.submit { settings.update { it.copy(filterEnabled = false) } }
            android.scope.launch { end.revoke() }
            shutdown()
        }

        fun onDestroy() {
            job?.cancel()
            android.scope.launch { end.destroyed() }
        }
    }

    /** What FilterController does: the setting first, then the start request, queued after earlier requests. */
    private fun Android.userOn() {
        commands.submit {
            settings.update { it.copy(filterEnabled = true) }
            startService()
        }
    }

    private fun Android.userOff() {
        commands.submit { settings.update { it.copy(filterEnabled = false) } }
    }

    private suspend fun settle() = repeat(SETTLE_STEPS) { yield() }

    private fun Android.assertActive(instances: Int) {
        assertNull(crash)
        assertTrue("state ${status.state.value}", status.state.value is FilterState.Active)
        assertTrue(settings.state.value.filterEnabled)
        assertTrue(instance!!.fake.tunnelOpen)
        assertEquals(instances, created)
    }

    private fun Android.assertOff() {
        assertNull(crash)
        assertEquals(FilterState.Off, status.state.value)
        assertTrue(status.isIdle())
        assertNull(instance)
        assertEquals(native.starts.size, native.stops.size)
    }

    @Test
    fun `off_then_on_during_shutdown - the start that reaches the dying instance ends Active`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.assertActive(instances = 1)

            android.userOff()
            settle() // follow closed the tunnel and stopped the service; the binding is still there
            assertEquals(FilterState.Off, status.state.value)
            android.userOn() // reaches the same instance, which is shutting down
            settle()
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    // CI run 48200580076 (API 37.2, FilterEndToEndTest.quick_off_on_ends_active): the user's start reached
    // Android after the filter showed Off but before the service's own stop, and the main thread had not run
    // its onStartCommand yet when the tunnel's binding ended.
    @Test
    fun `start_accepted_before_the_stop - the service is not brought down before startForeground`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.assertActive(instances = 1)

            android.beforeStop = {
                // FilterController.start(): the setting, then startForegroundService(); not delivered yet.
                // The setting is written here directly, not through the queue as FilterController does: the
                // write must land inside the stop, between the Off and Android's stop, where no queued command
                // can be placed; the queue is idle then, so it lands in the order a queued write would.
                settings.state.value = settings.state.value.copy(filterEnabled = true)
                android.requestStart()
            }
            android.userOff()
            settle()
            assertEquals(FilterState.Off, status.state.value)
            android.unbind() // the closed tunnel's binding ends before the main thread runs onStartCommand
            settle()
            assertNull(android.crash)
            android.deliverStarts()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    // S2 review M4: the same window on the two other ways the service stops, an error and a revoke.

    /** The user's start (the setting, then `startForegroundService()`) lands in the next stop, undelivered. */
    private fun Android.userStartInTheNextStop() {
        beforeStop = {
            settings.state.value = settings.state.value.copy(filterEnabled = true) // directly, as above
            requestStart()
        }
    }

    @Test
    fun `start_accepted_before_the_stop_after_an_error - the user's start relaunches the filter, Active`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.assertActive(instances = 1)

            android.userStartInTheNextStop()
            android.instance!!.runner.fail("filter failed") // closeWithError, then shutdown()
            settle()
            assertTrue(status.state.value is FilterState.Error)
            android.unbind()
            settle()
            assertNull(android.crash)
            android.deliverStarts() // a start after the error: the teardown may relaunch (final review I2)
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    @Test
    fun `start_accepted_before_the_stop_after_a_revoke - Off, and nothing relaunches the filter`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.assertActive(instances = 1)

            android.userStartInTheNextStop()
            android.instance!!.onRevoke()
            settle()
            android.unbind()
            settle()
            assertNull(android.crash)
            android.deliverStarts()
            settle()

            android.assertOff()
            assertFalse(settings.state.value.filterEnabled)
            assertEquals(1, android.created)
        }

    // Spec 5b §6 M10: a revoke used to discard every later start of the dying instance, so «VPN siempre activa»
    // starting the service again right after a revoke (say, another VPN that took over and let go) left it Off.
    @Test
    fun `system_start_after_revoke_turns_filter_back_on - the always-on start reaches the revoked instance`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.assertActive(instances = 1)

            android.instance!!.onRevoke()
            android.startService(fromSystem = true) // before the revoke step ran
            settle()
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    @Test
    fun `system_start_after_revoke_turns_filter_back_on - also after the revoke wrote the setting off`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()

            android.instance!!.onRevoke()
            settle() // the revoke step ran: Off, and the setting says off
            assertEquals(FilterState.Off, status.state.value)
            assertFalse(settings.state.value.filterEnabled)
            android.startService(fromSystem = true)
            settle()
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    @Test
    fun `system_start_after_revoke_then_user_off - the later off wins`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()

            android.instance!!.onRevoke()
            android.startService(fromSystem = true)
            settle()
            android.userOff()
            settle()
            android.unbind()
            settle()

            android.assertOff()
            assertFalse(settings.state.value.filterEnabled)
            assertEquals(1, android.created)
        }

    @Test
    fun `on_off_on - an off the filter never saw leaves it running, an off it saw ends in a restart`() =
        runBlocking {
            val android = Android(this, atOnce = true)
            android.userOn()
            settle()

            android.userOff()
            android.userOn() // before follow sees the off
            settle()
            android.assertActive(instances = 1)
            assertEquals(1, native.starts.size)

            android.userOff()
            settle()
            android.unbind()
            settle()
            android.userOn() // after the old instance is gone: a fresh one
            settle()
            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    @Test
    fun `off_during_start - the filter ends Off and nothing restarts it`() =
        runBlocking {
            val android = Android(this, atOnce = true)
            android.userOn()
            android.userOff() // before the new instance applied anything
            settle()

            android.assertOff()
            assertFalse(settings.state.value.filterEnabled)
            assertEquals(1, android.created)
        }

    @Test
    fun `on_off_on_seen - an off the filter saw between two requests ends Active after a restart`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()

            android.userOff()
            android.userOn() // follow sees the off before the on lands
            settle()
            assertEquals(FilterState.Off, status.state.value) // the instance waits for its binding to end
            assertEquals(1, android.created)
            assertTrue(settings.state.value.filterEnabled)
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            assertEquals(2, native.starts.size)
            coroutineContext.cancelChildren()
        }

    @Test
    fun `off_during_start_seen - an off after the filter started ends Off once the binding ends`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            android.userOff() // the new instance opens the tunnel before the off lands
            settle()
            assertEquals(FilterState.Off, status.state.value)
            val instance = android.instance
            assertNotNull("the instance waits for its binding", instance)
            assertFalse(instance!!.fake.tunnelOpen)
            android.unbind()
            settle()

            android.assertOff()
            assertFalse(settings.state.value.filterEnabled)
            assertEquals(1, android.created)
        }

    @Test
    fun `on_then_off_during_shutdown - the last request wins, off ends Off`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.userOff()
            settle()
            android.userOn() // reaches the dying instance
            android.userOff() // and the user changes their mind again before the teardown
            settle()
            android.unbind()
            settle()

            android.assertOff()
            assertEquals(1, android.created)
        }

    @Test
    fun `always_on_start_during_shutdown - the system's start turns the filter on again`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.userOff()
            settle()
            android.startService(fromSystem = true)
            settle()
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    // Final review I1: "VPN siempre activa" must not overwrite an off that came after it.
    @Test
    fun `always_on_start_then_user_off_during_shutdown - the later off wins`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.userOff()
            settle()
            android.startService(fromSystem = true) // reaches the dying instance
            settle()
            android.userOff() // the user's off comes after the system's start
            settle()
            android.unbind()
            settle()

            android.assertOff()
            assertFalse(settings.state.value.filterEnabled)
            assertEquals(1, android.created)
        }

    // Final review I2: an explicit start after an error is never dropped.
    @Test
    fun `user_start_after_error_during_shutdown - the filter starts again and ends Active`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.instance!!.runner.fail("filter failed") // the runner gave up: Error, the service stops
            settle()
            assertTrue(status.state.value is FilterState.Error)

            android.userOn() // the user saw the error and turns the filter on again
            settle()
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    @Test
    fun `error_without_a_new_start - the teardown does not relaunch a failing filter`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.instance!!.runner.fail("filter failed")
            settle()
            android.unbind()
            settle()

            assertTrue(status.state.value is FilterState.Error)
            assertNull(android.instance)
            assertEquals(1, android.created)
        }

    // Final review M6: a relaunch Android refuses is reported, not left as Off with the setting on.
    @Test
    fun `refused_relaunch - reports an error instead of a silent Off`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()
            android.userOff()
            settle()
            android.userOn() // reaches the dying instance
            settle()
            android.refuseStarts = true
            android.unbind()
            settle()

            assertEquals(FilterState.Error("service not started"), status.state.value)
            assertTrue(settings.state.value.filterEnabled)
            assertNull(android.instance)
        }

    // Spec 5b §6 M10: the model above runs on one thread. These rounds run the two races that cross threads in
    // production on real threads, ROUNDS times each, released together by a barrier.

    /** Settings whose writes run one after another, as DataStore's do, from any thread. */
    private class SerialSettings(
        initial: Settings,
    ) : SettingsRepository {
        val state = MutableStateFlow(initial)
        override val settings: Flow<Settings> = state

        override suspend fun update(transform: (Settings) -> Settings) {
            synchronized(this) { state.value = transform(state.value) }
        }
    }

    /** Runs [a] and [b] on two new threads released at the same moment; rethrows what either threw. */
    @Suppress("TooGenericExceptionCaught") // whatever a thread throws is rethrown on the test's thread
    private fun together(
        a: () -> Unit,
        b: () -> Unit,
    ) {
        val barrier = CyclicBarrier(2)
        val failures = ConcurrentLinkedQueue<Throwable>()
        val threads =
            listOf(a, b).map { work ->
                thread {
                    try {
                        barrier.await()
                        work()
                    } catch (e: Throwable) {
                        failures += e
                    }
                }
            }
        threads.forEach { it.join(JOIN_MS) }
        assertTrue("a thread hung", threads.none { it.isAlive })
        failures.firstOrNull()?.let { throw it }
    }

    @Test
    fun `restart_race_with_real_threads - a start and the shutdown, and a revoke and the system's start`() {
        repeat(ROUNDS) { round ->
            // The main thread delivers a start while the serial dispatcher shuts the instance down (S2 M1):
            // either the start sees the shutdown, or the shutdown stops with the start's id.
            val starts = ServiceStarts()
            assertEquals(ServiceStarts.Start.RUN, starts.onStart(false, 1))
            var start: ServiceStarts.Start? = null
            var stopId: Int? = null
            together({ start = starts.onStart(false, 2) }, { stopId = starts.shutdown() })
            assertTrue(
                "round $round: start $start, stop with $stopId",
                start == ServiceStarts.Start.STOP_AFTER_TEARDOWN || stopId == 2,
            )

            // Fix round 1 (I2): instance A is revoked and its teardown step is held on A's serial dispatcher;
            // «VPN siempre activa» starts instance B at once. The main thread queues A's write and then B's on the
            // app's command queue, whose worker threads run them; A's step runs on its own thread when released.
            revokeThenSystemStartInANewInstance(round)
        }
    }

    /** One round of the cross-instance revoke race; see `restart_race_with_real_threads`. */
    private fun revokeThenSystemStartInANewInstance(round: Int) {
        val settings = SerialSettings(Settings(filterEnabled = true))
        val status = FilterStatus()
        val queueScope = CoroutineScope(Dispatchers.IO + Job())
        val queue = SerialCommands(queueScope)
        val runnerA = FilterRunner(FakeFilterNative(), FakeHost(), status, clock).also { it.claim() }
        var relaunched = 0
        val a =
            FilterTeardown(runnerA, settings, status) {
                relaunched++
                true
            }
        val releaseA = CountDownLatch(1)
        val written = ArrayList<Job>()
        together(
            {
                // Main thread: A.onRevoke, then B.onStartCommand from the system.
                a.markRevoked()
                written += queue.submit { settings.update { it.copy(filterEnabled = false) } }
                releaseA.countDown()
                written += queue.submit { settings.update { it.copy(filterEnabled = true) } }
            },
            {
                // A's serial dispatcher: the revoke step and then the destroy step.
                releaseA.await()
                runBlocking {
                    a.revoke()
                    a.destroyed()
                }
            },
        )
        runBlocking { withTimeout(JOIN_MS) { written.forEach { it.join() } } }
        queueScope.cancel()
        assertTrue("round $round: B's start wins, the setting stays on", settings.state.value.filterEnabled)
        assertEquals("round $round: A relaunches nothing", 0, relaunched)
    }

    private companion object {
        const val SETTLE_STEPS = 50
        const val ROUNDS = 1_000
        const val JOIN_MS = 10_000L
    }
}
