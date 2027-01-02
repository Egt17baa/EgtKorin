// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.emptyPreferences
import io.github.egt17baa.egtkorin.files.ClockNow
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** The filter the user left on and that does not run is started again, and nothing else is ([FilterResume]). */
@OptIn(ExperimentalCoroutinesApi::class) // the test scheduler's virtual clock
class FilterResumeTest {
    private val status = FilterStatus()
    private val settings = FakeSettings()
    private var otherVpn: Boolean? = false
    private val gaveWay = FakeGaveWay()
    private var now = ClockNow(0, 60_000, 1)
    private val bootStore = MemoryStore()
    private val turn = turn()

    /** As each process makes it: all that one knows of the ones before is in [bootStore]. */
    private fun turn(other: () -> Boolean? = { otherVpn }) = VpnTurn(other, gaveWay, log())

    private fun log(): BootLog {
        val switches = suspend { settings.stored.first().let { it.filterEnabled to it.filesEnabled } }
        return BootLog(bootStore, { now }, switches)
    }

    private fun later(minutes: Int) {
        now = now.copy(elapsedMs = now.elapsedMs + minutes * MINUTE_MS)
    }

    /** A new process, that reads the settings of [repository]. */
    private fun fresh(repository: SettingsRepository = settings) =
        FilterResume(
            repository,
            status,
            turn(),
            consent = { ++consentAsked > 0 },
            start = { ++starts > 0 },
        )

    private var consent = true
    private var consentAsked = 0
    private var accepted = true
    private var starts = 0
    private val resume =
        FilterResume(
            settings,
            status,
            turn,
            consent = {
                consentAsked++
                consent
            },
            start = {
                starts++
                accepted
            },
        )

    @Test
    fun `a filter left on that does not run is started, and comes back paused if it was`() =
        runTest {
            assertEquals(ResumeOutcome.STARTED, resume.run(ResumeCause.CHECK))
            assertEquals(1, starts)

            val pause = Settings(filterEnabled = true, pausedUntilMs = Settings.PAUSED_UNTIL_REENABLED)
            settings.state.value = pause
            assertEquals(ResumeOutcome.STARTED, resume.run(ResumeCause.CHECK))
            assertEquals("the pause stays", pause, settings.state.value)
        }

    @Test
    fun `a start that was refused is tried again`() =
        runTest {
            accepted = false
            assertEquals(ResumeOutcome.REFUSED, resume.run(ResumeCause.CHECK))
            assertEquals(FilterState.Error(START_REFUSED_REASON), status.state.value)

            accepted = true
            assertEquals(ResumeOutcome.STARTED, resume.run(ResumeCause.CHECK))
            assertEquals(2, starts)
        }

    @Test
    fun `a switch that is off stays off, whatever the consent`() =
        runTest {
            settings.state.value = Settings(filterEnabled = false)
            for (given in listOf(true, false)) {
                consent = given
                assertEquals(ResumeOutcome.NOT_NEEDED, resume.run(ResumeCause.CHECK))
            }
            assertEquals(0, starts)
            assertTrue(status.isIdle())
        }

    /** The filter's own errors wait for the user, as today: only a start that Android refused is tried again. */
    @Test
    fun `one that runs, or that stopped by an error of its own, is left alone`() =
        runTest {
            val owner = Any()
            val states =
                listOf(
                    FilterState.Off,
                    FilterState.Starting,
                    FilterState.Active(emptySet()),
                    FilterState.Paused(1),
                    FilterState.Error(START_REFUSED_REASON),
                )
            for (state in states) {
                status.claim(owner, state)
                assertEquals("$state", ResumeOutcome.NOT_NEEDED, resume.run(ResumeCause.CHECK))
            }
            status.publish(owner, FilterState.Error(ENGINE_UNAVAILABLE_REASON))
            status.release(owner)
            assertEquals(ResumeOutcome.NOT_NEEDED, resume.run(ResumeCause.CHECK))
            assertEquals(0, starts)
        }

    @Test
    fun `without the VPN consent nothing is started, and that is said`() =
        runTest {
            consent = false
            assertEquals(ResumeOutcome.NO_CONSENT, resume.run(ResumeCause.CHECK))
            assertEquals(0, starts)
            assertFalse("the shield says it from the switch", status.state.value is FilterState.Error)
        }

    /** Asking for the consent disconnects the other VPN: only the person's tap may do it. */
    @Test
    fun `beside another VPN, or one that may be there, the consent is not even asked`() =
        runTest {
            otherVpn = true
            assertEquals(ResumeOutcome.OTHER_VPN, resume.run(ResumeCause.CHECK))
            otherVpn = null
            assertEquals(ResumeOutcome.UNKNOWN, resume.run(ResumeCause.CHECK))
            assertEquals(0, consentAsked)
            assertEquals(0, starts)
            assertEquals("the shield says it from the switch", FilterState.Off, status.state.value)
        }

    /** Left at its limit while Android answered about the networks: the other VPN may have come since. */
    @Test
    fun `a try that was left never asks for the consent`() =
        runTest {
            val left = Job()
            val late =
                turn {
                    left.cancel()
                    false
                }
            val resume = FilterResume(settings, status, late, { ++consentAsked > 0 }, { ++starts > 0 })
            launch(left) { resume.run(ResumeCause.APP) }.join()
            assertEquals(0, consentAsked)
            assertEquals(0, starts)
        }

    private suspend fun assertWaits(
        why: String,
        resume: FilterResume = fresh(),
        cause: ResumeCause = ResumeCause.CHECK,
    ) {
        assertEquals(why, ResumeOutcome.GAVE_WAY, resume.run(cause))
        assertEquals("$why: the consent is not even asked", 0, consentAsked)
    }

    /** Turned on at night and unlocked in the morning: the other VPN may be connecting now, and then it is not seen. */
    @Test
    fun `a check that comes first, long after the phone started, waits ten minutes, in whatever process`() =
        runTest {
            gaveWay.stored = true
            later(8 * 60)
            assertWaits("the first of this boot")
            later(9)
            assertWaits("the count goes on in a new process")
            later(2)
            assertEquals(ResumeOutcome.STARTED, fresh().run(ResumeCause.CHECK))
        }

    /** The other VPN starts with the same word from Android. */
    @Test
    fun `the ten minutes count from Android's word, once, if it comes later`() =
        runTest {
            gaveWay.stored = true
            assertWaits("the first check")
            later(9)
            assertWaits("the phone has started", cause = ResumeCause.BOOT)
            later(2)
            assertWaits("two minutes after the word")
            assertWaits("told again", cause = ResumeCause.BOOT)
            later(9)
            assertEquals(ResumeOutcome.STARTED, fresh().run(ResumeCause.CHECK))
        }

    /** The settings are not read in time: neither try gets to look for another VPN. */
    @Test
    fun `a check waits though both tries of the boot were left`() =
        runTest {
            gaveWay.stored = true
            val slow =
                object : SettingsRepository by settings {
                    override val stored = flow<Settings> { awaitCancellation() }
                }
            later(60)
            val queue = SerialCommands(backgroundScope)
            val switches = suspend { slow.stored.first().let { it.filterEnabled to it.filesEnabled } }
            val turn = VpnTurn({ otherVpn }, gaveWay, BootLog(bootStore, { now }, switches))
            val resume = FilterResume(slow, status, turn, { ++consentAsked > 0 }, { ++starts > 0 })
            val said = mutableListOf<ResumeOutcome>()
            resumeTwice({ limitMs, answer -> queue.submit(limitMs) { answer(resume.run(ResumeCause.BOOT)) } }) {
                said += it
            }.join()
            assertEquals(listOf(ResumeOutcome.UNKNOWN), said)
            later(2)
            assertWaits("two minutes later")
        }

    /** It tries nothing of the filter: another VPN may start long after it. */
    @Test
    fun `a change of the clock does not start the ten minutes`() =
        runTest {
            gaveWay.stored = true
            log().watchStarts()
            later(20)
            assertWaits("the first check")
            later(9)
            log().watchStarts()
            assertWaits("nine minutes after it")
            later(2)
            assertEquals(ResumeOutcome.STARTED, fresh().run(ResumeCause.CHECK))
        }

    @Test
    fun `a new boot counts from its own start`() =
        runTest {
            gaveWay.stored = true
            assertWaits("the first")
            now = ClockNow(0, 11 * MINUTE_MS, 2)
            assertWaits("the next one")
            now = ClockNow(0, 60 * MINUTE_MS, 3)
            bootStore.writes = false
            assertWaits("this one could not be written")
            now = ClockNow(0, 12 * MINUTE_MS, -1)
            assertWaits("no count of boots")
        }

    @Test
    fun `a record that cannot be read holds the checks, not the app open`() =
        runTest {
            gaveWay.stored = true
            assertWaits("the first")
            later(20)
            bootStore.reads = false
            assertWaits("unreadable")
            assertEquals(ResumeOutcome.STARTED, fresh().run(ResumeCause.APP))
        }

    @Test
    fun `the app open and its update start it though it gave way`() =
        runTest {
            for (cause in listOf(ResumeCause.APP, ResumeCause.UPDATE)) {
                gaveWay.stored = true
                resume.run(ResumeCause.BOOT)
                assertEquals("$cause", ResumeOutcome.STARTED, resume.run(cause))
            }
        }

    @Test
    fun `a phone that starts with nothing to give way to is as always`() =
        runTest {
            assertEquals("a check first", ResumeOutcome.STARTED, resume.run(ResumeCause.CHECK))
            assertEquals(ResumeOutcome.STARTED, resume.run(ResumeCause.BOOT))
            assertEquals(ResumeOutcome.STARTED, resume.run(ResumeCause.CHECK))
        }

    /** It counts as a yes, and nobody is told that there was another VPN. */
    @Test
    fun `not knowing whether it gave way is not a no`() =
        runTest {
            gaveWay.stored = null
            assertEquals(ResumeOutcome.UNKNOWN, resume.run(ResumeCause.BOOT))
            assertEquals(0, consentAsked)
        }

    @Test
    fun `another VPN is said though it cannot be written down`() =
        runTest {
            otherVpn = true
            gaveWay.writes = false
            assertEquals(ResumeOutcome.OTHER_VPN, resume.run(ResumeCause.BOOT))
        }

    /** As the store while its file cannot be read: the screens get the defaults, where the filter is off. */
    @Test
    fun `settings that cannot be read are not a switch that is off`() =
        runTest {
            val read = CompletableDeferred<Settings>()
            val unreadable =
                object : SettingsRepository by settings {
                    override val settings = flowOf(Settings())
                    override val stored = flow { emit(read.await()) }
                }
            val outcome = async { FilterResume(unreadable, status, turn, { true }, { true }).run(ResumeCause.APP) }
            runCurrent()
            assertFalse("it waits", outcome.isCompleted)
            read.complete(Settings(filterEnabled = true))
            assertEquals(ResumeOutcome.STARTED, outcome.await())
        }

    /** What a boot says, and when, with a command that takes each of [tookMs]. */
    private suspend fun TestScope.bootSays(vararg tookMs: Long): Pair<List<ResumeOutcome>, Long> {
        val queue = SerialCommands(backgroundScope)
        val said = mutableListOf<ResumeOutcome>()
        val left = tookMs.toMutableList()
        val asked = { limitMs: Long, answer: (ResumeOutcome) -> Unit ->
            queue.submit(limitMs) {
                delay(left.removeAt(0))
                answer(resume.run(ResumeCause.CHECK))
            }
        }
        resumeTwice(asked) { said += it }.join()
        return said to currentTime
    }

    @Test
    fun `a reboot too slow for the first try starts the filter with the second`() =
        runTest {
            assertEquals(listOf(ResumeOutcome.STARTED) to 5_100L, bootSays(60_000, 100))
            assertEquals(1, starts)
        }

    @Test
    fun `a reboot whose two tries get no answer says it, before Android stops waiting`() =
        runTest {
            val (said, atMs) = bootSays(60_000, 60_000)
            assertEquals(listOf(ResumeOutcome.UNKNOWN), said)
            assertEquals(0, starts)
            assertTrue("$atMs ms", atMs <= 8_000)
        }

    @Test
    fun `a reboot that got its answer asks no more`() =
        runTest {
            accepted = false
            assertEquals(listOf(ResumeOutcome.REFUSED), bootSays(0).first)
            assertEquals(1, starts)
        }

    private class FakeGaveWay : GaveWayStore {
        var stored: Boolean? = false
        var writes = true

        override suspend fun read(): Boolean? = stored

        override suspend fun write(gaveWay: Boolean) {
            if (!writes) throw IOException("no space")
            stored = gaveWay
        }
    }

    /** What a DataStore holds, with no file. */
    private class MemoryStore : DataStore<Preferences> {
        private val state = MutableStateFlow(emptyPreferences())
        var reads = true
        var writes = true
        override val data = state.onStart { if (!reads) throw IOException("unreadable") }

        override suspend fun updateData(transform: suspend (Preferences) -> Preferences): Preferences {
            if (!reads || !writes) throw IOException("no store")
            return transform(state.value).also { state.value = it }
        }
    }

    private companion object {
        const val MINUTE_MS = 60_000L
    }

    /** Android refuses while an instance has taken the status (the system's own start): that one knows better. */
    @Test
    fun `a refusal beside an instance that runs is no failure`() =
        runTest {
            val beside =
                FilterResume(settings, status, turn, consent = { true }, start = {
                    status.claim(this, FilterState.Starting)
                    false
                })
            assertEquals(ResumeOutcome.NOT_NEEDED, beside.run(ResumeCause.CHECK))
            assertEquals(FilterState.Starting, status.state.value)
        }
}
