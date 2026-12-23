// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FilterCommandsTest {
    private val clock = TestClock()
    private val settings = FakeSettings()
    private val dao = FakeAllowedDao()
    private val commands = FilterCommands(settings, dao, clock)

    private fun inputsFrom(
        lists: ActiveLists?,
        neverBlock: List<String>,
    ): Flow<FilterInputs> {
        val network = MutableStateFlow(DefaultNetwork())
        return filterInputs(settings.state, dao.exceptions(), MutableStateFlow(lists), network, neverBlock)
    }

    private suspend fun until(condition: () -> Boolean) {
        withTimeout(5_000) { while (!condition()) yield() }
    }

    @Test
    fun `allow_adds_domain_and_reloads - an added exception reaches the running filter in place`() =
        runBlocking {
            val native = FakeFilterNative()
            val runner = FilterRunner(native, FakeHost(), FilterStatus(), clock).also { it.claim() }
            val inputs = inputsFrom(testLists("malware"), listOf("github.com"))
            val follow = launch { runner.follow(inputs) }
            until { native.starts.isNotEmpty() }

            assertEquals(AllowResult.ADDED, commands.allow("Bad.Example."))
            until { native.updates.isNotEmpty() }

            assertEquals(listOf("bad.example"), dao.rows.value.map { it.domain })
            val sent = (native.lastConfig()["allow"] as List<*>).map { (it as Map<*, *>)["domain"] }
            assertEquals(listOf("github.com", "bad.example"), sent)
            assertEquals(1, native.starts.size) // reloaded in place, the tunnel is not cut
            follow.cancel()
        }

    /**
     * Re-review andc N3: «Permitir este dominio» now comes only from a danger alert posted before the upgrade, and
     * every danger alert was phishing or malware, which an exception (ads and trackers only) never lets through. The
     * action adds nothing and does not dismiss the alert: the receiver replaces it with «No se puede permitir».
     */
    @Test
    fun `allow_action_from_an_old_danger_alert_adds_nothing`() =
        runBlocking {
            val dismiss = handleAction(NotificationActionReceiver.ACTION_ALLOW, 0, "bad.example", commands)

            assertFalse(dismiss)
            assertTrue(dao.rows.value.isEmpty())
        }

    @Test
    fun `allow_invalid_domain - nothing stored, the alert stays`() =
        runBlocking {
            assertFalse(handleAction(NotificationActionReceiver.ACTION_ALLOW, 0, "not a domain", commands))
            assertFalse(handleAction(NotificationActionReceiver.ACTION_ALLOW, 0, null, commands))
            assertTrue(dao.rows.value.isEmpty())
        }

    @Test
    fun `allow_cap_on_the_write_path - a full list stores nothing, a domain already there still counts`() =
        runBlocking {
            val full = (0 until AllowListPolicy.MAX_ENTRIES).map { AllowedDomainEntity("d$it.example", 1) }
            dao.rows.value = full

            assertEquals(AllowResult.FULL, commands.allow("new.example"))
            assertFalse(handleAction(NotificationActionReceiver.ACTION_ALLOW, 0, "new.example", commands))
            assertEquals(full, dao.rows.value)
            assertEquals(AllowResult.ADDED, commands.allow("D7.Example."))
            assertEquals(AllowResult.INVALID, commands.allow("not a domain"))
            assertEquals(AllowListPolicy.MAX_ENTRIES, dao.rows.value.size)
        }

    @Test
    fun `allow_cap_counts_bytes - long names fill the list before the entry cap`() =
        runBlocking {
            val long = "a".repeat(60) + "." + "b".repeat(60) + "." + "c".repeat(60) + ".example"
            var n = 0
            var last = AllowResult.ADDED
            while (last == AllowResult.ADDED && n <= AllowListPolicy.MAX_ENTRIES) {
                last = commands.allow("$n.$long")
                if (last == AllowResult.ADDED) n++
            }

            assertEquals(AllowResult.FULL, last)
            assertTrue(n < AllowListPolicy.MAX_ENTRIES)
            assertTrue(dao.usage().bytes <= AllowListPolicy.MAX_BYTES)
            assertEquals(n, dao.rows.value.size)
        }

    @Test
    fun `pause_actions - 15 min from now, until re-enabled, resume, resume only when due`() =
        runBlocking {
            handleAction(NotificationActionReceiver.ACTION_PAUSE, FilterNotifications.PAUSE_15_MIN_MS, null, commands)
            assertEquals(clock.now + 15 * 60_000, settings.state.value.pausedUntilMs)

            handleAction(NotificationActionReceiver.ACTION_RESUME_IF_DUE, 0, null, commands)
            assertEquals(clock.now + 15 * 60_000, settings.state.value.pausedUntilMs) // not due yet

            clock.now += 15 * 60_000
            handleAction(NotificationActionReceiver.ACTION_RESUME_IF_DUE, 0, null, commands)
            assertEquals(0L, settings.state.value.pausedUntilMs)

            val untilResumed = NotificationActionReceiver.UNTIL_REENABLED
            handleAction(NotificationActionReceiver.ACTION_PAUSE, untilResumed, null, commands)
            assertEquals(Settings.PAUSED_UNTIL_REENABLED, settings.state.value.pausedUntilMs)
            handleAction(NotificationActionReceiver.ACTION_RESUME_IF_DUE, 0, null, commands)
            assertEquals(Settings.PAUSED_UNTIL_REENABLED, settings.state.value.pausedUntilMs)

            handleAction(NotificationActionReceiver.ACTION_RESUME, 0, null, commands)
            assertEquals(0L, settings.state.value.pausedUntilMs)
        }

    @Test
    fun `disable_by_revoke - the filter is off and a pause the user chose stays`() =
        runBlocking {
            commands.pause(clock.now + 60_000)

            commands.disableByRevoke()

            assertFalse(settings.state.value.filterEnabled)
            assertEquals(clock.now + 60_000, settings.state.value.pausedUntilMs)
        }

    @Test
    fun `set_category_and_disable - categories toggle, disable clears the pause and ends follow`() =
        runBlocking {
            commands.setCategory(FilterCategory.ADS, enabled = false)
            assertEquals(FilterCategory.entries.toSet() - FilterCategory.ADS, settings.state.value.categories)
            commands.setCategory(FilterCategory.ADS, enabled = true)
            assertEquals(FilterCategory.entries.toSet(), settings.state.value.categories)

            val native = FakeFilterNative()
            val host = FakeHost()
            val status = FilterStatus()
            val runner = FilterRunner(native, host, status, clock).also { it.claim() }
            val inputs = inputsFrom(lists = null, neverBlock = emptyList())
            val follow = launch { runner.follow(inputs) }
            until { native.starts.isNotEmpty() }
            commands.pause(clock.now + 1)
            commands.disable()

            follow.join() // follow returns once the filter is disabled
            assertFalse(settings.state.value.filterEnabled)
            assertEquals(0L, settings.state.value.pausedUntilMs)
            // follow itself closed the tunnel: Android never destroys a VpnService whose interface is up.
            assertFalse(host.tunnelOpen)
            assertEquals(native.starts.size, native.stops.size)
            assertEquals(FilterState.Off, status.state.value)
            assertTrue(status.isIdle())
        }

    @Test
    fun `boot_receiver_restarts_only_if_enabled - and only with the VPN consent still granted`() {
        assertTrue(shouldStartOnBoot(Settings(filterEnabled = true), vpnPrepared = true))
        assertFalse(shouldStartOnBoot(Settings(filterEnabled = false), vpnPrepared = true))
        assertFalse(shouldStartOnBoot(Settings(filterEnabled = true), vpnPrepared = false))
        val paused = Settings(filterEnabled = true, pausedUntilMs = Settings.PAUSED_UNTIL_REENABLED)
        assertTrue(shouldStartOnBoot(paused, vpnPrepared = true))
    }

    /**
     * Allow-categories: a grant names its categories (a malware block's: malware only); it reaches the running engine
     * as stored, and a later plain grant (ads and trackers) adds to it, never takes it away.
     */
    @Test
    fun `allow_with_categories - stored and sent as granted, merged by later grants`() =
        runBlocking {
            val native = FakeFilterNative()
            val runner = FilterRunner(native, FakeHost(), FilterStatus(), clock).also { it.claim() }
            val follow = launch { runner.follow(inputsFrom(testLists("malware"), emptyList())) }
            until { native.starts.isNotEmpty() }

            assertEquals(AllowResult.ADDED, commands.allow("Bad.Example.", setOf(FilterCategory.MALWARE)))
            until { native.updates.isNotEmpty() }

            fun sent() = (native.lastConfig()["allow"] as List<*>).single() as Map<*, *>
            assertEquals(listOf("malware"), sent()["categories"])

            assertEquals(AllowResult.ADDED, commands.allow("bad.example"))
            until { native.updates.size >= 2 }
            assertEquals(listOf("ads", "trackers", "malware"), sent()["categories"])
            val merged = setOf(FilterCategory.ADS, FilterCategory.TRACKERS, FilterCategory.MALWARE)
            assertEquals(
                merged,
                dao.rows.value
                    .single()
                    .categories,
            )
            follow.cancel()
        }
}
