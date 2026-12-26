// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import io.github.egt17baa.egtkorin.ui.ListsAge
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class FilterRunnerTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val host = FakeHost()
    private val status = FilterStatus()
    private val runner = FilterRunner(native, host, status, clock).also { it.claim() }

    /** Starts the filter, then makes its thread fail [times] times (one tick each). */
    private fun failThread(times: Int) {
        repeat(times) {
            native.status.keys.forEach { native.status[it] = 2 }
            runner.tick() // stops the failed thread; restarts it (or gives up)
            clock.now += RestartPolicy.MAX_DELAY_MS
            runner.tick() // a pending restart happens here
        }
    }

    /** Every native handle handed out (filters and pass-throughs) was stopped again. */
    private fun assertEveryHandleStopped() =
        assertEquals((native.starts.size + native.passthroughs.size).toLong(), native.stops.size.toLong())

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

        assertEquals(listOf(1L, 2L), native.stops) // the failed filter, then the bridge that covered the wait
        assertEquals(listOf(101), native.passthroughs.map { it.first })
        assertEquals(listOf(100, 102), native.starts.map { it.first })
        assertEquals(3L, runner.filterHandle)
        assertTrue(status.state.value is FilterState.Active)
    }

    @Test
    fun `give_up_in_lockdown_starts_passthrough - the tunnel stays, pass-through on a new dup, Fallback and alert`() {
        host.lockdown = true
        runner.apply(inputs(settings = Settings(filterEnabled = true, upstream = Upstream.CLOUDFLARE)))

        failThread(4)

        val (fd, upstream) = native.passthroughs.last() // the fallback, after the bridges between restarts
        assertEquals(host.nextFd - 1, fd)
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

        assertEquals(0, host.fallbacks) // the short bridges between restarts are not the fallback
        assertEquals(1, host.closes)
        assertFalse(host.tunnelOpen)
        assertTrue(status.state.value is FilterState.Error)
        assertEquals(1, host.errors)
        assertEquals(1, host.shutdowns)
        assertEveryHandleStopped()
    }

    @Test
    fun `start_failure_is_retried_then_gives_up - a list that never loads ends in Error without a crash`() {
        native.failStart = true
        runner.apply(inputs())

        repeat(5) {
            clock.now += RestartPolicy.MAX_DELAY_MS
            runner.tick()
        }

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
    fun `revoke_stops_the_filter - filter stopped, tunnel closed, Off (the setting goes through the queue)`() =
        runBlocking {
            val settings = FakeSettings()
            runner.apply(inputs())

            FilterTeardown(runner, settings, status) { error("no restart after a revoke") }.revoke()

            assertEquals(listOf(1L), native.stops)
            assertEquals(1, host.closes)
            assertEquals(FilterState.Off, status.state.value)
            // Fix round 1 (I2): onRevoke queues the write on the app's command queue, not the teardown.
            assertTrue(settings.state.value.filterEnabled)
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

        assertEquals(1L, native.stops.first())
        clock.now += RestartPolicy.MAX_DELAY_MS
        runner.tick()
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
        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = StrictPrivateDns.YES)))
        assertEquals(StrictPrivateDns.YES, status.privateDnsBypass.value)

        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = StrictPrivateDns.NO)))
        assertEquals(StrictPrivateDns.NO, status.privateDnsBypass.value)

        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = StrictPrivateDns.YES)))
        runner.stop()
        assertEquals(StrictPrivateDns.NO, status.privateDnsBypass.value)
    }

    @Test
    fun `private_dns_not_known_is_published_as_such - before the state that says Active`() {
        val seen = mutableListOf<Pair<StrictPrivateDns, FilterState>>()
        native.onStart = { seen += status.privateDnsBypass.value to status.state.value }

        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = StrictPrivateDns.UNKNOWN)))

        assertEquals(listOf(StrictPrivateDns.UNKNOWN to FilterState.Starting), seen)
        assertEquals(StrictPrivateDns.UNKNOWN, status.privateDnsBypass.value)
        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }

    @Test
    fun `operator_fallback_flag - Operador without usable DNS raises the flag, real DNS or stop clears it`() {
        val operator = Settings(filterEnabled = true, upstream = Upstream.OPERATOR)
        runner.apply(inputs(settings = operator, network = DefaultNetwork()))
        assertTrue(status.operatorFallback.value)

        runner.apply(inputs(settings = operator, network = DefaultNetwork(listOf("192.0.2.53:53"))))
        assertFalse(status.operatorFallback.value)

        runner.apply(inputs(network = DefaultNetwork())) // Quad9 chosen: no stand-in
        assertFalse(status.operatorFallback.value)

        runner.apply(inputs(settings = operator, network = DefaultNetwork()))
        runner.stop()
        assertFalse(status.operatorFallback.value)
    }

    @Test
    fun `library_missing_closes_every_dup - the dup is closed and the filter stops at once, no restarts`() {
        host.lockdown = true
        native.libraryMissing = true
        runner.apply(inputs())

        repeat(4) { runner.tick() }

        assertEquals(listOf(100), host.closedFds) // the only dup handed out, never taken by the native side
        assertTrue(native.passthroughs.isEmpty()) // a pass-through cannot work without the library either
        assertEquals(FilterState.Error("engine unavailable"), status.state.value)
        assertEquals(1, host.closes)
        assertEquals(1, host.errors)
        assertEquals(1, host.shutdowns)
    }

    @Test
    fun `engine_unavailable_goes_straight_to_error - no tunnel dup, no start, no restart, no pass-through`() {
        host.lockdown = true
        native.engineAvailable = false

        assertFalse(runner.ensureEngine())
        runner.apply(inputs())
        repeat(4) { runner.tick() }

        assertEquals(100, host.nextFd) // no descriptor was ever handed out
        assertTrue(native.starts.isEmpty())
        assertTrue(native.passthroughs.isEmpty())
        assertEquals(FilterState.Error("engine unavailable"), status.state.value)
        assertEquals(1, host.errors)
        assertEquals(1, host.shutdowns)
    }

    @Test
    fun `engine_available - ensureEngine lets the filter start`() {
        assertTrue(runner.ensureEngine())
        runner.apply(inputs())

        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }

    @Test
    fun `stale_runner_keeps_out_of_the_status - an old instance stopping late does not report Off`() {
        runner.apply(inputs(network = DefaultNetwork(privateDnsStrict = StrictPrivateDns.YES)))
        val newer = FilterRunner(native, FakeHost(), status, clock)
        newer.claim()
        newer.apply(inputs(network = DefaultNetwork(privateDnsStrict = StrictPrivateDns.YES)))

        runner.stop() // the old instance's teardown lands after the new one is Active
        runner.revoke()

        assertEquals(FilterState.Active(emptySet()), status.state.value)
        assertEquals(StrictPrivateDns.YES, status.privateDnsBypass.value)
        assertFalse(status.isIdle())
        newer.stop()
        assertEquals(FilterState.Off, status.state.value)
        assertTrue(status.isIdle())
    }

    @Test
    fun `failed_thread_shows_retrying - nothing filters until the restart (re-review N5)`() {
        runner.apply(inputs())
        native.status[1L] = 2

        runner.tick()

        assertEquals(FilterState.Retrying, status.state.value)
        clock.now += 1_000
        runner.tick()
        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }

    @Test
    fun `failed_reload_is_retried_with_backoff - from the tick until the engine accepts it`() {
        runner.apply(inputs())
        native.failUpdate = true
        val adsOnly = Settings(filterEnabled = true, categories = setOf(FilterCategory.ADS))

        runner.apply(inputs(settings = adsOnly)) // attempt 1 fails
        runner.tick() // too early
        clock.now += 1_000
        runner.tick() // attempt 2 fails
        clock.now += 1_000
        runner.tick() // too early: the wait doubled
        clock.now += 1_000
        runner.tick() // attempt 3 fails
        assertEquals(3, native.updateAttempts)
        assertEquals(FilterState.Active(emptySet()), status.state.value) // the old filter goes on

        native.failUpdate = false
        clock.now += 4_000
        runner.tick()
        runner.tick()

        assertEquals(4, native.updateAttempts)
        assertEquals(1, native.starts.size)
        val missing = FilterCategory.entries.toSet() - FilterCategory.ADS
        assertEquals(FilterState.Active(missing), status.state.value)
    }

    @Test
    fun `fail_closes_with_error - an early failure of the service never leaves it in Starting`() {
        runner.apply(inputs())

        runner.fail("start failed")

        assertEquals(FilterState.Error("start failed"), status.state.value)
        assertEquals(listOf(1L), native.stops)
        assertEquals(1, host.closes)
        assertEquals(1, host.errors)
        assertEquals(1, host.shutdowns)
    }

    @Test
    fun `no_tunnel - without the VPN permission the runner reports an error and stops`() {
        host.canOpen = false

        runner.apply(inputs())

        assertTrue(native.starts.isEmpty())
        assertTrue(status.state.value is FilterState.Error)
        assertEquals(1, host.shutdowns)
    }

    // Final review I3: one bad list never stops the whole filter, and restarts are spaced out.

    @Test
    fun `a_list_that_does_not_load_degrades_to_partial - the other lists filter, its category is missing`() {
        native.badLists = setOf("phishing")

        runner.apply(inputs())

        assertEquals(FilterState.Active(setOf(FilterCategory.PHISHING)), status.state.value)
        assertEquals(2, native.starts.size) // the full start failed, the one without phishing ran
        assertFalse("\"kind\":\"phishing\"" in native.starts.last().second)
        assertEquals(0, host.errors)
    }

    // Task 8 review (fail-open), fix round 1 (C1): a list the engine cannot read or hold right now says nothing about
    // the list. The filter starts at once without it (its category shown missing, never Retrying or Error), and the
    // list is tried again with a bounded backoff, reloaded in place when it loads: the tunnel is not restarted.
    @Test
    fun `transient_list_error_keeps_the_rest_filtering - the category is missing until the list loads`() {
        for (kind in listOf(KorinErrorKind.IO, KorinErrorKind.MEMORY, KorinErrorKind.INTERNAL)) {
            val native = FakeFilterNative()
            val host = FakeHost()
            val status = FilterStatus()
            val runner = FilterRunner(native, host, status, clock).also { it.claim() }
            native.badLists = setOf("phishing")
            native.badListKind = kind

            runner.apply(inputs())

            assertEquals("$kind", FilterState.Active(setOf(FilterCategory.PHISHING)), status.state.value)
            assertEquals("$kind: the full start, then the one without phishing", 2, native.starts.size)
            // Persistent: ten minutes of ticks, still filtering the rest, never the bridge, a bounded number of tries.
            val before = native.validations.size
            repeat(600) {
                clock.now += 1_000
                runner.tick()
                assertEquals("$kind", FilterState.Active(setOf(FilterCategory.PHISHING)), status.state.value)
            }
            val tries = native.validations.size - before
            assertTrue("$kind: retried ($tries)", tries in 5..30)
            assertEquals("$kind: no restart", 2, native.starts.size)
            assertTrue("$kind: no bridge", native.passthroughs.isEmpty())
            assertEquals(0, host.errors)

            native.badLists = emptySet() // the storage or memory came back
            clock.now += 60_000
            runner.tick()

            assertEquals("$kind: every category filters", FilterState.Active(emptySet()), status.state.value)
            assertTrue("$kind: reloaded with phishing", "\"kind\":\"phishing\"" in native.updates.last().second)
            assertEquals("$kind: in place, the tunnel kept", 2, native.starts.size)
            assertTrue(native.passthroughs.isEmpty())
        }
    }

    @Test
    fun `transient_then_content - a deferred list the engine then refuses for its content stays out`() {
        native.badLists = setOf("phishing")
        native.badListKind = KorinErrorKind.IO
        runner.apply(inputs())
        native.badListKind = KorinErrorKind.CONTENT
        val before = native.validations.size

        repeat(600) {
            clock.now += 1_000
            runner.tick()
        }

        assertEquals(FilterState.Active(setOf(FilterCategory.PHISHING)), status.state.value)
        assertEquals("checked once more, then left out", 1, native.validations.size - before)
    }

    @Test
    fun `content_list_error_still_drops_its_category - only content is a bad list`() {
        native.badLists = setOf("phishing")
        native.badListKind = KorinErrorKind.CONTENT

        runner.apply(inputs())

        assertEquals(FilterState.Active(setOf(FilterCategory.PHISHING)), status.state.value)
    }

    @Test
    fun `a_reload_with_a_list_that_does_not_load_keeps_the_rest - Partial at once, no endless retries`() {
        runner.apply(inputs())
        native.badLists = setOf("malware")
        val next = testLists("ads", "trackers", "phishing", "malware").copy(generatedAtUnix = 1_796_000_001L)

        runner.apply(inputs(lists = next, allowed = listOf("example.org")))
        clock.now += 60_000
        runner.tick()

        assertEquals(FilterState.Active(setOf(FilterCategory.MALWARE)), status.state.value)
        assertEquals(1, native.updates.size)
        assertFalse("\"kind\":\"malware\"" in native.updates.single().second)
        assertEquals(1, native.starts.size)
    }

    /**
     * FP-7 round 2: the copy kept for a withheld kind filters only while its own signed manifest's
     * date is current by the app's stale threshold; at the first tick past it the filter reloads without it, in place,
     * once. Its kind is missing all along.
     */
    @Test
    fun `a_kept_copy_that_goes_stale_leaves_the_filter_at_the_next_tick - its kind stays missing`() {
        val copy = File("/data/lists/gen-0/malware-0123456789abcdef.kfl")
        val keptAt = clock.now / 1000 - ListsAge.STALE_AFTER_SECONDS
        val lists =
            testLists("ads", "trackers", "phishing").copy(
                named = setOf("ads", "trackers", "phishing"),
                withheld = setOf("malware"),
                kept = mapOf("malware" to copy),
                keptAt = mapOf("malware" to keptAt),
            )
        runner.apply(inputs(lists = lists))
        assertTrue(copy.path in native.starts.single().second)
        assertEquals(FilterState.Active(setOf(FilterCategory.MALWARE)), status.state.value)

        clock.now += 999
        runner.tick()
        assertTrue(native.updates.isEmpty())

        clock.now += 1
        runner.tick()
        assertEquals(1, native.updates.size)
        assertFalse(copy.path in native.updates.single().second)
        assertEquals(FilterState.Active(setOf(FilterCategory.MALWARE)), status.state.value)
        repeat(5) {
            clock.now += 1_000
            runner.tick()
        }
        assertEquals("reloaded once", 1, native.updates.size)
        assertEquals(1, native.starts.size)
    }

    @Test
    fun `no_lists_at_all - the filter runs without lists and every category is missing`() {
        runner.apply(inputs())

        runner.apply(inputs(lists = null)) // the lists of a revoked key were dropped, nothing replaced them

        assertEquals(FilterState.Active(FilterCategory.entries.toSet()), status.state.value)
        assertEquals(
            "[]",
            native.updates
                .single()
                .second
                .substringAfter("\"lists\":")
                .substringBefore(",\"allow\""),
        )
    }

    @Test
    fun `restarts_are_spaced - 1 s, 10 s, 60 s, with DNS bridged meanwhile, then the runner gives up`() {
        runner.apply(inputs())
        native.status[1L] = 2

        runner.tick() // failure 1
        assertEquals(FilterState.Retrying, status.state.value)
        assertEquals(1, native.passthroughs.size) // DNS keeps working, unfiltered, until the restart
        clock.now += 999
        runner.tick()
        assertEquals(1, native.starts.size)
        clock.now += 1
        runner.tick()
        assertEquals(2, native.starts.size)
        assertTrue(status.state.value is FilterState.Active)

        native.status[runner.filterHandle] = 2
        runner.tick() // failure 2
        clock.now += 9_999
        runner.tick()
        assertEquals(2, native.starts.size)
        clock.now += 1
        runner.tick()
        assertEquals(3, native.starts.size)

        native.status[runner.filterHandle] = 2
        runner.tick() // failure 3
        clock.now += 59_999
        runner.tick()
        assertEquals(3, native.starts.size)
        clock.now += 1
        runner.tick()
        assertEquals(4, native.starts.size)

        native.status[runner.filterHandle] = 2
        runner.tick() // failure 4 within 10 minutes: give up
        assertTrue(status.state.value is FilterState.Error)
        assertEveryHandleStopped()
    }

    /**
     * Review M-10 (lane C): the block notice names the sources and date of the lists the engine has loaded, never
     * those of a generation installed after it: until a reload succeeds, the loaded lists stay the previous ones.
     */
    @Test
    fun loaded_lists_are_the_ones_the_engine_took_not_the_installed_ones() {
        assertNull(runner.loadedLists)
        val first = testLists("phishing", "malware")
        runner.apply(inputs(lists = first))
        assertEquals(first, runner.loadedLists)

        val file = File("/data/lists/gen-1/phishing-0123456789abcdef.kfl")
        val newer = ActiveLists(1_796_100_000L, mapOf("phishing" to file))
        native.failUpdate = true
        runner.apply(inputs(lists = newer)) // installed, but the engine kept the previous lists
        assertEquals(first, runner.loadedLists)

        native.failUpdate = false
        runner.apply(inputs(lists = newer))
        assertEquals(newer, runner.loadedLists)
    }

    @Test
    fun `restart_rereads_the_lists - a newer generation is used even if no switch was reported`() {
        val newer = ActiveLists(1_796_100_000L, mapOf("ads" to File("/data/lists/gen-1/ads-0123456789abcdef.kfl")))
        val reread = FilterRunner(native, host, status, clock, currentLists = { newer }).also { it.claim() }
        reread.apply(inputs())
        native.status[1L] = 2

        reread.tick()
        clock.now += 1_000
        reread.tick()

        assertTrue("gen-1/ads" in native.starts.last().second)
        assertEquals(FilterState.Active(FilterCategory.entries.toSet() - FilterCategory.ADS), status.state.value)
    }

    @Test
    fun `fallback_follows_resolver_changes - Operador on a new network restarts the pass-through there`() {
        host.lockdown = true
        val operator = Settings(filterEnabled = true, upstream = Upstream.OPERATOR)
        runner.apply(inputs(settings = operator, network = DefaultNetwork(listOf("192.0.2.53:53"))))
        failThread(4)
        assertEquals(FilterState.Fallback, status.state.value)
        val before = native.passthroughs.size

        runner.apply(inputs(settings = operator, network = DefaultNetwork(listOf("198.51.100.1:53"))))

        assertEquals(before + 1, native.passthroughs.size)
        assertEquals("[\"198.51.100.1:53\"]", native.passthroughs.last().second)
        assertEquals(FilterState.Fallback, status.state.value)
        assertEquals(1, host.fallbacks) // one alert, not one per network change
        runner.apply(inputs(settings = operator, network = DefaultNetwork(listOf("198.51.100.1:53"))))
        assertEquals(before + 1, native.passthroughs.size) // same resolvers: nothing restarted
    }

    // Final review M3: Active only once Android routes the other apps' DNS through the tunnel.

    @Test
    fun `active_waits_for_the_vpn_network - Starting until Android reports it`() {
        host.vpnReady = false
        runner.apply(inputs())
        assertEquals(FilterState.Starting, status.state.value)
        assertEquals(1, native.starts.size) // the engine already runs: queries are filtered as they arrive

        clock.now += 500
        host.vpnReady = true
        runner.onVpnNetwork()

        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }

    /**
     * General audit A-M1 (re-judged under the owner's invariant): a VPN network Android never reports is not a
     * protected one. Past 2 s the state stays Starting (never Active), the runner keeps checking, and once
     * [FilterRunner.VPN_CONFIRM_MS] pass without it the start counts as failed: the restart path takes over
     * (Retrying, then Fallback or Error), never Active.
     */
    @Test
    fun `an_unconfirmed_vpn_network_is_never_active - Starting, then a failure`() {
        host.vpnReady = false
        runner.apply(inputs())

        clock.now += 3_000
        runner.tick()
        assertEquals(FilterState.Starting, status.state.value)
        clock.now += FilterRunner.VPN_CONFIRM_MS
        runner.tick()

        assertTrue(status.state.value !is FilterState.Active)
        assertEquals(FilterState.Retrying, status.state.value)
        assertEquals(1, native.stops.size) // the unconfirmed start was stopped, to be restarted
    }

    @Test
    fun `a_late_vpn_network_still_publishes - within the confirmation bound`() {
        host.vpnReady = false
        runner.apply(inputs())
        clock.now += 10_000
        runner.tick()
        assertEquals(FilterState.Starting, status.state.value)

        host.vpnReady = true
        runner.onVpnNetwork()

        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }

    /**
     * General audit A-M2: Android reports the VPN network lost while the service lives. The published state is
     * lowered to Starting at once and confirmed again; never left Active on a network that is gone.
     */
    @Test
    fun `a_lost_vpn_network_lowers_the_state - Starting until it is back`() {
        runner.apply(inputs())
        assertEquals(FilterState.Active(emptySet()), status.state.value)

        host.vpnReady = false
        runner.onVpnNetworkLost()
        assertEquals(FilterState.Starting, status.state.value)

        host.vpnReady = true
        runner.onVpnNetwork()
        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }

    @Test
    fun `a_lost_vpn_network_that_never_comes_back_ends_in_a_failure`() {
        runner.apply(inputs())
        host.vpnReady = false
        runner.onVpnNetworkLost()

        clock.now += FilterRunner.VPN_CONFIRM_MS
        runner.tick()

        assertEquals(FilterState.Retrying, status.state.value)
    }

    @Test
    fun `a_reload_while_waiting - the newest state is the one published`() {
        host.vpnReady = false
        runner.apply(inputs())
        val adsOff = Settings(filterEnabled = true, categories = FilterCategory.entries.toSet() - FilterCategory.ADS)

        runner.apply(inputs(settings = adsOff))
        assertEquals(FilterState.Starting, status.state.value)
        host.vpnReady = true
        runner.tick()

        assertEquals(FilterState.Active(setOf(FilterCategory.ADS)), status.state.value)
    }

    // N4: the route is waited for only on the first publication after a start or a restart.

    @Test
    fun `reload_without_vpn_callback_does_not_show_starting_again - pause, categories and network publish at once`() {
        runner.apply(inputs())
        assertEquals(FilterState.Active(emptySet()), status.state.value)
        host.vpnReady = false // no VPN callback again: the network stays routed, Android just says nothing new
        val until = clock.now + 15 * 60_000
        val paused = Settings(filterEnabled = true, pausedUntilMs = until)
        val adsOff = Settings(filterEnabled = true, categories = FilterCategory.entries.toSet() - FilterCategory.ADS)

        runner.apply(inputs(settings = paused))
        assertEquals("pause", FilterState.Paused(until), status.state.value)
        runner.apply(inputs(settings = adsOff))
        assertEquals("category change", FilterState.Active(setOf(FilterCategory.ADS)), status.state.value)
        runner.apply(inputs(settings = adsOff, network = DefaultNetwork(listOf("198.51.100.1:53"))))
        assertEquals("network change", FilterState.Active(setOf(FilterCategory.ADS)), status.state.value)

        assertEquals(1, native.starts.size)
        assertEquals(2, native.updates.size) // the network change gives the same configuration: no reload
    }

    @Test
    fun `restart_waits_for_the_route_again - Starting after a restart until Android reports the VPN network`() {
        runner.apply(inputs())
        assertEquals(FilterState.Active(emptySet()), status.state.value)
        host.vpnReady = false
        native.status[1L] = 2

        runner.tick() // the thread failed: Retrying, bridged
        clock.now += 1_000
        runner.tick() // the restart

        assertEquals(2, native.starts.size)
        assertEquals(FilterState.Starting, status.state.value)
        host.vpnReady = true
        runner.onVpnNetwork()
        assertEquals(FilterState.Active(emptySet()), status.state.value)
    }
}
