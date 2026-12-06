// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FilterRunnerTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val host = FakeHost()
    private val status = FilterStatus()
    private val runner = FilterRunner(native, host, status, clock)

    /** Starts the filter, then makes its thread fail [times] times (one tick each). */
    private fun failThread(times: Int) {
        repeat(times) {
            native.status.keys.forEach { native.status[it] = 2 }
            runner.tick() // stops the failed thread; restarts it (or gives up)
            runner.tick() // a pending restart happens here
        }
    }

    @Test
    fun `starts_with_a_duplicate_descriptor - the tunnel stays open and the state is Active`() {
        runner.apply(inputs())

        assertEquals(listOf(100), native.starts.map { it.first })
        assertTrue(host.tunnelOpen)
        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }

    @Test
    fun `failed_thread_restarts - status 2 stops the old handle and starts a new one on a new dup`() {
        runner.apply(inputs())

        failThread(1)

        assertEquals(listOf(1L), native.stops)
        assertEquals(listOf(100, 101), native.starts.map { it.first })
        assertEquals(2L, runner.filterHandle)
        assertTrue(status.state.value is FilterState.Active)
    }

    @Test
    fun `give_up_in_lockdown_starts_passthrough - the tunnel stays, pass-through on a new dup, Fallback and alert`() {
        host.lockdown = true
        runner.apply(inputs(settings = Settings(filterEnabled = true, upstream = Upstream.CLOUDFLARE)))

        failThread(4)

        assertEquals(1, native.passthroughs.size)
        val (fd, upstream) = native.passthroughs.single()
        assertEquals(104, fd)
        assertTrue(upstream.startsWith("[\"1.1.1.1:53\""))
        assertEquals(FilterState.Fallback, status.state.value)
        assertEquals(1, host.fallbacks)
        assertEquals(0, host.closes)
        assertEquals(0, host.shutdowns)
        assertEquals(0L, runner.filterHandle) // no events from a pass-through
        runner.apply(inputs(settings = Settings(filterEnabled = true, pausedUntilMs = clock.now + 1)))
        assertTrue(native.updates.isEmpty()) // a pass-through has no engine to reload
        assertEquals(FilterState.Fallback, status.state.value)
    }

    @Test
    fun `give_up_without_lockdown_stops_vpn_and_notifies - tunnel closed, Error, alert, service stops`() {
        runner.apply(inputs())

        failThread(4)

        assertTrue(native.passthroughs.isEmpty())
        assertEquals(1, host.closes)
        assertFalse(host.tunnelOpen)
        assertTrue(status.state.value is FilterState.Error)
        assertEquals(1, host.errors)
        assertEquals(1, host.shutdowns)
        assertEquals(native.starts.size.toLong(), native.stops.size.toLong()) // every handle was stopped
    }

    @Test
    fun `start_failure_is_retried_then_gives_up - a list that never loads ends in Error without a crash`() {
        native.failStart = true
        runner.apply(inputs())

        repeat(5) { runner.tick() }

        assertEquals(4, native.starts.size)
        assertTrue(status.state.value is FilterState.Error)
        assertEquals(1, host.closes)
    }

    @Test
    fun `pause_sends_paused_config_and_schedules_resume - reload with paused true and a resume alarm`() {
        runner.apply(inputs())
        val until = clock.now + 15 * 60_000

        runner.apply(inputs(settings = Settings(filterEnabled = true, pausedUntilMs = until)))

        assertEquals(1, native.starts.size) // the tunnel is not cut
        assertEquals(true, native.lastConfig()["paused"])
        assertEquals(listOf(until), host.scheduled)
        assertEquals(FilterState.Paused(until), status.state.value)
    }

    @Test
    fun `pause_until_reenabled - paused without an alarm`() {
        runner.apply(inputs(settings = Settings(filterEnabled = true, pausedUntilMs = Settings.PAUSED_UNTIL_REENABLED)))

        assertEquals(true, native.lastConfig()["paused"])
        assertTrue(host.scheduled.isEmpty())
        assertEquals(FilterState.Paused(Settings.PAUSED_UNTIL_REENABLED), status.state.value)
    }

    @Test
    fun `pause_expiry - the tick resumes filtering and clears the pause`() {
        val until = clock.now + 60_000
        runner.apply(inputs(settings = Settings(filterEnabled = true, pausedUntilMs = until)))

        clock.now = until
        runner.tick()

        assertEquals(false, native.lastConfig()["paused"])
        assertEquals(1, host.pauseExpired)
        assertTrue(status.state.value is FilterState.Active)
        assertTrue(host.cancels > 0)
    }

    @Test
    fun `revoke_sets_off_and_disables - filter stopped, tunnel closed, Off, filterEnabled false`() =
        runBlocking {
            val settings = FakeSettings()
            runner.apply(inputs())

            revokeFilter(runner, settings)

            assertEquals(listOf(1L), native.stops)
            assertEquals(1, host.closes)
            assertEquals(FilterState.Off, status.state.value)
            assertFalse(settings.state.value.filterEnabled)
            runner.apply(inputs()) // a late input after the revoke starts nothing
            assertEquals(1, native.starts.size)
        }

    @Test
    fun `stop_is_idempotent - the tunnel is closed exactly once`() {
        runner.apply(inputs())

        runner.stop()
        runner.stop()

        assertEquals(1, host.closes)
        assertEquals(listOf(1L), native.stops)
        assertEquals(FilterState.Off, status.state.value)
    }

    @Test
    fun `reload_failure_keeps_filter - an invalid reload keeps the running filter and its state`() {
        runner.apply(inputs())
        native.failUpdate = true

        runner.apply(inputs(settings = Settings(filterEnabled = true, categories = setOf(FilterCategory.ADS))))
        runner.tick()

        assertTrue(native.stops.isEmpty())
        assertEquals(1, native.starts.size)
        assertEquals(1L, runner.filterHandle)
        assertEquals(FilterState.Active(emptySet()), status.state.value)
        assertEquals(0, host.closes)
    }

    @Test
    fun `callback_exception_contained - a throwing status call counts as a failure, never escapes`() {
        runner.apply(inputs())
        native.statusThrows = true

        runner.tick()
        runner.tick()

        assertEquals(listOf(1L), native.stops)
        assertEquals(2, native.starts.size)
    }

    @Test
    fun `network_change_reconfigures_operator_dns - a new default network reloads the upstreams`() {
        val operator = Settings(filterEnabled = true, upstream = Upstream.OPERATOR)
        runner.apply(inputs(settings = operator, network = DefaultNetwork(listOf("192.0.2.53:53"))))

        val moved = DefaultNetwork(listOf("198.51.100.1:53", "[2001:db8::1]:53"))
        runner.apply(inputs(settings = operator, network = moved))

        assertEquals(listOf("198.51.100.1:53", "[2001:db8::1]:53"), native.lastConfig()["upstream"])
        assertEquals(1, native.updates.size)
    }

    @Test
    fun `network_change_without_operator - same configuration, no reload`() {
        runner.apply(inputs())

        runner.apply(inputs(network = DefaultNetwork(listOf("198.51.100.1:53"))))

        assertTrue(native.updates.isEmpty())
    }

    @Test
    fun `private_dns_strict_sets_bypass_flag - strict private DNS raises the flag, stop clears it`() {
        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = true)))
        assertTrue(status.privateDnsBypass.value)

        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = false)))
        assertFalse(status.privateDnsBypass.value)

        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = true)))
        runner.stop()
        assertFalse(status.privateDnsBypass.value)
    }

    @Test
    fun `library_missing_closes_every_dup - no copy of the tunnel is left open, then the tunnel closes`() {
        host.lockdown = true
        native.libraryMissing = true
        runner.apply(inputs())

        repeat(4) { runner.tick() }

        // 4 filter starts and 1 pass-through attempt, each on its own dup, all closed here.
        assertEquals(listOf(100, 101, 102, 103, 104), host.closedFds)
        assertTrue(status.state.value is FilterState.Error)
        assertEquals(1, host.closes)
    }

    @Test
    fun `no_tunnel - without the VPN permission the runner reports an error and stops`() {
        host.canOpen = false

        runner.apply(inputs())

        assertTrue(native.starts.isEmpty())
        assertTrue(status.state.value is FilterState.Error)
        assertEquals(1, host.shutdowns)
    }
}
