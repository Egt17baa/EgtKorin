// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The filter the user left on and that does not run is started again, and nothing else is ([FilterResume]). */
class FilterResumeTest {
    private val status = FilterStatus()
    private val settings = FakeSettings()
    private var consent = true
    private var accepted = true
    private var starts = 0
    private val resume =
        FilterResume(settings, status, consent = { consent }, start = {
            starts++
            accepted
        })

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

    /** Android refuses while an instance has taken the status (the system's own start): that one knows better. */
    @Test
    fun `a refusal beside an instance that runs is no failure`() =
        runTest {
            val beside =
                FilterResume(settings, status, consent = { true }, start = {
                    status.claim(this, FilterState.Starting)
                    false
                })
            assertEquals(ResumeOutcome.NOT_NEEDED, beside.run())
            assertEquals(FilterState.Starting, status.state.value)
        }
}
