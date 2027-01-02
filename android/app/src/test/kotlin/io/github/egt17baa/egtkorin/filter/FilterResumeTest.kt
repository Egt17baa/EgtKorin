// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The filter the user left on and that does not run is started again, and nothing else is ([FilterResume]). */
@OptIn(ExperimentalCoroutinesApi::class) // the test scheduler's virtual clock
class FilterResumeTest {
    private val status = FilterStatus()
    private val settings = FakeSettings()
    private var otherVpn: Boolean? = false
    private var consent = true
    private var consentAsked = 0
    private var accepted = true
    private var starts = 0
    private val resume =
        FilterResume(
            settings,
            status,
            otherVpn = { otherVpn },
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
            assertEquals(ResumeOutcome.STARTED, resume.run())
            assertEquals(1, starts)

            val pause = Settings(filterEnabled = true, pausedUntilMs = Settings.PAUSED_UNTIL_REENABLED)
            settings.state.value = pause
            assertEquals(ResumeOutcome.STARTED, resume.run())
            assertEquals("the pause stays", pause, settings.state.value)
        }

    @Test
    fun `a start that was refused is tried again`() =
        runTest {
            accepted = false
            assertEquals(ResumeOutcome.REFUSED, resume.run())
            assertEquals(FilterState.Error(START_REFUSED_REASON), status.state.value)

            accepted = true
            assertEquals(ResumeOutcome.STARTED, resume.run())
            assertEquals(2, starts)
        }

    @Test
    fun `a switch that is off stays off, whatever the consent`() =
        runTest {
            settings.state.value = Settings(filterEnabled = false)
            for (given in listOf(true, false)) {
                consent = given
                assertEquals(ResumeOutcome.NOT_NEEDED, resume.run())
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
                assertEquals("$state", ResumeOutcome.NOT_NEEDED, resume.run())
            }
            status.publish(owner, FilterState.Error(ENGINE_UNAVAILABLE_REASON))
            status.release(owner)
            assertEquals(ResumeOutcome.NOT_NEEDED, resume.run())
            assertEquals(0, starts)
        }

    @Test
    fun `without the VPN consent nothing is started, and that is said`() =
        runTest {
            consent = false
            assertEquals(ResumeOutcome.NO_CONSENT, resume.run())
            assertEquals(0, starts)
            assertFalse("the shield says it from the switch", status.state.value is FilterState.Error)
        }

    /** Asking for the consent disconnects the other VPN: only the person's tap may do it. */
    @Test
    fun `beside another VPN, or one that may be there, the consent is not even asked`() =
        runTest {
            otherVpn = true
            assertEquals(ResumeOutcome.OTHER_VPN, resume.run())
            otherVpn = null
            assertEquals(ResumeOutcome.UNKNOWN, resume.run())
            assertEquals(0, consentAsked)
            assertEquals(0, starts)
            assertEquals("the shield says it from the switch", FilterState.Off, status.state.value)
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
            val outcome = async { FilterResume(unreadable, status, { false }, { true }, { true }).run() }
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
                answer(resume.run())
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

    /** Android refuses while an instance has taken the status (the system's own start): that one knows better. */
    @Test
    fun `a refusal beside an instance that runs is no failure`() =
        runTest {
            val beside =
                FilterResume(settings, status, { false }, consent = { true }, start = {
                    status.claim(this, FilterState.Starting)
                    false
                })
            assertEquals(ResumeOutcome.NOT_NEEDED, beside.run())
            assertEquals(FilterState.Starting, status.state.value)
        }
}
