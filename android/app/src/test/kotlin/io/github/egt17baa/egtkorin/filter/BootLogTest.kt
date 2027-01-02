// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.apps.scanCursorDataStore
import io.github.egt17baa.egtkorin.files.ClockNow
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** Whether the protection was seen to start by itself, and the card that says so ([BootLog], [BootCard]). */
class BootLogTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var now = ClockNow(0, 0, 1)
    private var filterOn = true
    private var filesOn = false
    private var readable = true
    private val log by lazy {
        BootLog(
            scanCursorDataStore(scope) { File(folder.root, "boot.preferences_pb") },
            { now },
            {
                check(readable) { "datastore" }
                filterOn to filesOn
            },
        )
    }

    @After
    fun close() = scope.cancel()

    private fun enter(entry: BootEntry) = runBlocking { log.entered(entry) }

    private fun runs() = runBlocking { log.filterRuns() }

    private fun later(minutes: Int) {
        now = now.copy(elapsedMs = now.elapsedMs + minutes * 60_000L)
    }

    private fun reboot() {
        now = now.copy(elapsedMs = 30_000, boot = now.boot + 1)
    }

    /** A boot before this one, where the app was open and «Entendido» tapped. */
    private fun usedBefore() {
        enter(BootEntry.APP)
        runs()
        runBlocking { log.understood() }
        reboot()
    }

    private fun card(
        filterRuns: Boolean = true,
        watchRuns: Boolean = false,
        privateDns: Boolean = false,
    ) = BootCard.of(BootSeen(runBlocking { log.record.first() }, now), filterRuns, watchRuns, privateDns)

    @Test
    fun `it is said before any failure, while the filter runs and was never seen to start by itself`() {
        enter(BootEntry.APP)
        runs()
        assertEquals(BootCard.UNSEEN, card())
        assertNull("off, or paused", card(filterRuns = false))
        assertNull("the private DNS goes first", card(privateDns = true))
    }

    @Test
    fun `a boot where Android came first and the filter ran ends it for ever`() {
        for (first in listOf(BootEntry.BROADCAST, BootEntry.SYSTEM)) {
            reboot()
            enter(first)
            assertEquals("$first: it has not run yet", first == BootEntry.BROADCAST, card() == BootCard.UNSEEN)
            runs()
            assertNull("$first", card())
            reboot()
            enter(BootEntry.OTHER)
            assertNull("$first, and the next one", card())
        }
    }

    @Test
    fun `neither the app, nor an update, nor a start that failed, nor a switch turned on later is by itself`() {
        for (first in listOf(BootEntry.APP, BootEntry.OTHER)) {
            reboot()
            enter(first)
            enter(BootEntry.BROADCAST)
            runs()
            assertEquals("$first", BootCard.UNSEEN, card())
        }
        reboot()
        enter(BootEntry.BROADCAST)
        runBlocking { log.filterFailed() }
        runs()
        assertEquals("it failed", BootCard.UNSEEN, card())
        reboot()
        filterOn = false
        enter(BootEntry.BROADCAST)
        runs()
        assertEquals("it was off", BootCard.UNSEEN, card())
        reboot()
        runs()
        enter(BootEntry.OTHER)
        assertEquals("nobody had noted this boot", BootCard.UNSEEN, card())
    }

    @Test
    fun `Android starting the filter itself counts, whatever the switch said`() {
        filterOn = false
        enter(BootEntry.SYSTEM)
        filterOn = true
        runs()
        assertNull(card())
    }

    @Test
    fun `a switch turned on after the first word, or a boot not noted, counts for nothing`() {
        filterOn = false
        enter(BootEntry.BROADCAST)
        filterOn = true
        enter(BootEntry.BROADCAST)
        runs()
        assertEquals(BootCard.UNSEEN, card())
        reboot()
        enter(BootEntry.BROADCAST)
        reboot()
        runs()
        enter(BootEntry.OTHER)
        assertEquals("what ran was in the next one", BootCard.UNSEEN, card())
    }

    @Test
    fun `«Entendido» ends it, and hides no failure`() {
        usedBefore()
        enter(BootEntry.APP)
        runs()
        assertNull(card())
        later(10)
        assertEquals(BootCard.FILTER_FAILED, card())
    }

    @Test
    fun `a failure is said ten minutes after the app was opened, not after the boot`() {
        filesOn = true
        usedBefore()
        later(8 * 60)
        enter(BootEntry.APP)
        runs()
        assertNull("just opened", card())
        later(9)
        enter(BootEntry.APP)
        assertNull("opened again", card())
        later(1)
        assertEquals(BootCard.FILTER_FAILED, card())
        assertEquals("the private DNS is no reason of it", BootCard.FILTER_FAILED, card(privateDns = true))
        assertNull("it does not run now: the shield says it", card(filterRuns = false))
        assertNull("and the watch is not the one to blame", card(filterRuns = false, watchRuns = true))
    }

    @Test
    fun `a broadcast that comes, in time or late, is no failure`() {
        usedBefore()
        enter(BootEntry.APP)
        runs()
        later(2)
        enter(BootEntry.BROADCAST)
        later(60)
        assertNull("in time", card())

        reboot()
        enter(BootEntry.APP)
        later(10)
        assertEquals(BootCard.FILTER_FAILED, card())
        enter(BootEntry.BROADCAST)
        assertNull("late", card())
    }

    @Test
    fun `nothing failed if anything else came first, or the next boot goes well`() {
        for (first in listOf(BootEntry.BROADCAST, BootEntry.SYSTEM, BootEntry.OTHER)) {
            usedBefore()
            enter(first)
            enter(BootEntry.APP)
            runs()
            later(10)
            assertNull("$first", card())
            reboot()
        }
        enter(BootEntry.APP)
        later(10)
        assertEquals(BootCard.FILTER_FAILED, card())
        reboot()
        later(20)
        assertNull("nothing is known of this boot yet", card())
        enter(BootEntry.BROADCAST)
        runs()
        later(10)
        assertNull(card())
    }

    @Test
    fun `an app just installed has failed in nothing`() {
        enter(BootEntry.APP)
        runBlocking { log.understood() }
        later(10)
        assertNull(card())
    }

    @Test
    fun `with the switch off, a failure is only of the files' watch, if it was on`() {
        usedBefore()
        filterOn = false
        filesOn = true
        enter(BootEntry.APP)
        later(10)
        assertNull("the watch does not run", card(filterRuns = false))
        assertEquals(BootCard.WATCH_FAILED, card(filterRuns = false, watchRuns = true))
        reboot()
        filesOn = false
        enter(BootEntry.APP)
        later(10)
        assertNull("both were off", card(filterRuns = false, watchRuns = true))
    }

    /** Android's word may be asked for twice; anyone else's switches, read later, may not be those of the boot. */
    @Test
    fun `switches that could not be read at the boot are not guessed later`() {
        fun unreadAtFirst(first: BootEntry) {
            readable = false
            enter(first)
            readable = true
            enter(first)
        }
        usedBefore()
        unreadAtFirst(BootEntry.APP)
        later(10)
        assertNull("the switch of then is not known", card())
        for (first in listOf(BootEntry.SYSTEM, BootEntry.BROADCAST)) {
            reboot()
            unreadAtFirst(first)
            runs()
            val byItself = runBlocking { log.record.first() }.everByItself
            assertEquals("$first", first == BootEntry.BROADCAST, byItself)
        }
    }

    @Test
    fun `without Android's count of boots nothing is kept nor said`() {
        now = now.copy(boot = -1)
        enter(BootEntry.APP)
        runs()
        later(10)
        assertNull(runBlocking { log.record.first() }.boot)
        assertNull(card())
        assertNull("nothing read", BootCard.of(null, filterRuns = true, watchRuns = true, privateDns = false))
    }
}
