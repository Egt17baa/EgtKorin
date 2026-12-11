// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * While a failed filter waits for its restart, DNS keeps working unfiltered through a bridge, visibly
 * (policy of 2026-12-08: fail open, bounded, with a notice). Re-review N3, N5, N6 and N7.
 */
class FilterRestartWaitTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val host = FakeHost()
    private val status = FilterStatus()
    private val operator = Settings(filterEnabled = true, upstream = Upstream.OPERATOR)

    private fun runner(
        reread: (() -> ActiveLists?)? = null,
        stillTrusted: (ActiveLists) -> Boolean = { false },
    ) = FilterRunner(native, host, status, clock, reread, stillTrusted).also { it.claim() }

    private fun network(vararg dns: String) = DefaultNetwork(dns.toList())

    /** The filter (handle 1) fails once: a restart is due in 1 s and the bridge (handle 2) covers the wait. */
    private fun failOnce(runner: FilterRunner) {
        native.status[runner.filterHandle] = 2
        runner.tick()
    }

    // N5: the wait is not shown as a plain start.

    @Test
    fun `a bridged wait shows Retrying - unfiltered, not Starting and never protected`() {
        val runner = runner()
        runner.apply(inputs())

        failOnce(runner)

        assertEquals(FilterState.Retrying, status.state.value)
        clock.now += 1_000
        runner.tick()
        assertTrue(status.state.value is FilterState.Active)
    }

    @Test
    fun `a wait without a bridge is Starting - nothing answers DNS then`() {
        val runner = runner()
        runner.apply(inputs())
        native.failPassthrough = true

        failOnce(runner)

        assertEquals(FilterState.Starting, status.state.value)
    }

    @Test
    fun `a bridge that stops during the wait turns Retrying into Starting`() {
        val runner = runner()
        runner.apply(inputs())
        failOnce(runner)
        val bridge = 2L // the filter was 1

        native.status[bridge] = 2
        runner.tick()

        assertEquals(FilterState.Starting, status.state.value)
    }

    // N3: the bridge follows the network's resolvers like the fallback does.

    @Test
    fun `the bridge follows resolver changes while a restart waits`() {
        val runner = runner()
        runner.apply(inputs(settings = operator, network = network("192.0.2.53:53")))
        failOnce(runner)
        assertEquals("[\"192.0.2.53:53\"]", native.passthroughs.last().second)

        runner.apply(inputs(settings = operator, network = network("198.51.100.1:53")))

        assertEquals(2, native.passthroughs.size)
        assertEquals("[\"198.51.100.1:53\"]", native.passthroughs.last().second)
        assertTrue("the old bridge is stopped", 2L in native.stops)
        assertEquals(FilterState.Retrying, status.state.value)
        runner.apply(inputs(settings = operator, network = network("198.51.100.1:53")))
        assertEquals("same resolvers: nothing restarted", 2, native.passthroughs.size)

        clock.now += 1_000
        runner.tick() // the restart itself uses the new resolvers and stops the bridge
        assertTrue(status.state.value is FilterState.Active)
        assertTrue("198.51.100.1" in native.starts.last().second)
        assertTrue(3L in native.stops)
    }

    // N6: a restart whose lists re-read finds nothing.

    @Test
    fun `nothing installed on re-read - lists that still verify are kept and the bundled snapshot is asked for`() {
        val runner = runner(reread = { null }, stillTrusted = { true })
        runner.apply(inputs())
        failOnce(runner)

        clock.now += 1_000
        runner.tick()

        assertTrue("\"kind\":\"malware\"" in native.starts.last().second)
        assertEquals(FilterState.Active(emptySet()), status.state.value)
        assertEquals(1, host.listsRequests)
    }

    @Test
    fun `nothing installed on re-read - lists that no longer verify are dropped, never kept`() {
        val runner = runner(reread = { null }, stillTrusted = { false })
        runner.apply(inputs())
        failOnce(runner)

        clock.now += 1_000
        runner.tick()

        assertFalse("\"kind\":\"malware\"" in native.starts.last().second)
        val state = status.state.value
        assertTrue(state is FilterState.Active && FilterCategory.MALWARE in state.missing) // shown as Partial
        assertEquals(1, host.listsRequests)
    }

    @Test
    fun `lists found on re-read are used and nothing is asked for`() {
        val newer = testLists("ads", "trackers", "phishing", "malware")
        val runner = runner(reread = { newer })
        runner.apply(inputs())
        failOnce(runner)

        clock.now += 1_000
        runner.tick()

        assertEquals(0, host.listsRequests)
        assertTrue(status.state.value is FilterState.Active)
    }

    // N7: inputs that never arrive (settings unreadable) end in a visible error.

    @Test
    fun `no inputs within 30 s of the start - Error, tunnel closed, service stopped`() {
        val runner = runner()

        clock.now += 29_999
        runner.tick()
        assertEquals(FilterState.Starting, status.state.value)

        clock.now += 1
        runner.tick()

        assertEquals(FilterState.Error(INPUTS_UNAVAILABLE_REASON), status.state.value)
        assertEquals(1, host.shutdowns)
        assertEquals(1, host.errors)
    }

    @Test
    fun `inputs that arrive in time cancel the bound`() {
        val runner = runner()
        clock.now += 29_000
        runner.apply(inputs())

        clock.now += 60_000
        runner.tick()

        assertTrue(status.state.value is FilterState.Active)
    }
}
