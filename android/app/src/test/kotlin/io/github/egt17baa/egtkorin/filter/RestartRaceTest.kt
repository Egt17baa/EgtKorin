// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Quick toggles against Android's lifecycle for a VpnService, reduced to what the restart race depends
 * on: a service is destroyed only once it is neither started nor bound, and the VPN binding ends some time
 * after the tunnel closes. Each instance wires [ServiceStarts], [FilterRunner] and [FilterTeardown] the way
 * `EgtKorinVpnService` does. Whatever the interleaving, on must end Active and off must end Off.
 */
class RestartRaceTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val status = FilterStatus()
    private val settings = FakeSettings(Settings(filterEnabled = false))

    private inner class Android(
        val scope: CoroutineScope,
    ) {
        var instance: Instance? = null
        var created = 0
        var started = false

        fun startService(fromSystem: Boolean = false) {
            val i = instance ?: Instance(this).also { instance = it }.also { created++ }
            started = true
            i.onStartCommand(fromSystem)
        }

        fun stopSelf() {
            started = false
            destroyIfDone()
        }

        /** Android drops the VPN binding of a closed tunnel, later than the close itself. */
        fun unbind() {
            instance?.bound = false
            destroyIfDone()
        }

        private fun destroyIfDone() {
            val i = instance ?: return
            if (started || i.bound) return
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
        private val runner = FilterRunner(native, host, status, clock)
        private val end = FilterTeardown(runner, settings, status) { android.startService() }
        private var job: Job? = null

        fun onStartCommand(fromSystem: Boolean) {
            when (starts.onStart(fromSystem)) {
                ServiceStarts.Start.RUN -> {
                    runner.claim()
                    job =
                        android.scope.launch {
                            if (fromSystem) settings.update { it.copy(filterEnabled = true) }
                            runner.follow(settings.state.map { inputs(settings = it) })
                            shutdown()
                        }
                }
                ServiceStarts.Start.ENABLE -> android.scope.launch { settings.update { it.copy(filterEnabled = true) } }
                ServiceStarts.Start.NONE -> Unit
                ServiceStarts.Start.STOP_AFTER_TEARDOWN -> {
                    if (fromSystem) end.systemStartedWhileShuttingDown()
                    android.stopSelf()
                }
            }
        }

        fun shutdown() {
            if (starts.shutdown()) android.stopSelf()
        }

        fun onDestroy() {
            job?.cancel()
            android.scope.launch { end.destroyed() }
        }
    }

    /** What FilterController does: the setting first, then the start request. */
    private fun Android.userOn() {
        settings.state.value = settings.state.value.copy(filterEnabled = true)
        startService()
    }

    private fun userOff() {
        settings.state.value = settings.state.value.copy(filterEnabled = false)
    }

    private suspend fun settle() = repeat(SETTLE_STEPS) { yield() }

    private fun Android.assertActive(instances: Int) {
        assertTrue("state ${status.state.value}", status.state.value is FilterState.Active)
        assertTrue(settings.state.value.filterEnabled)
        assertTrue(instance!!.fake.tunnelOpen)
        assertEquals(instances, created)
    }

    private fun Android.assertOff() {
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

            userOff()
            settle() // follow closed the tunnel and stopped the service; the binding is still there
            assertEquals(FilterState.Off, status.state.value)
            android.userOn() // reaches the same instance, which is shutting down
            settle()
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    @Test
    fun `on_off_on - an off the filter never saw leaves it running, an off it saw ends in a restart`() =
        runBlocking {
            val android = Android(this)
            android.userOn()
            settle()

            userOff()
            android.userOn() // before follow sees the off
            settle()
            android.assertActive(instances = 1)
            assertEquals(1, native.starts.size)

            userOff()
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
            val android = Android(this)
            android.userOn()
            userOff() // before the new instance applied anything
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
            userOff()
            settle()
            android.userOn() // reaches the dying instance
            userOff() // and the user changes their mind again before the teardown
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
            userOff()
            settle()
            android.startService(fromSystem = true)
            settle()
            android.unbind()
            settle()

            android.assertActive(instances = 2)
            coroutineContext.cancelChildren()
        }

    private companion object {
        const val SETTLE_STEPS = 50
    }
}
