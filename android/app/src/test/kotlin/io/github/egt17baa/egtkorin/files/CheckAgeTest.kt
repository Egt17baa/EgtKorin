// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Audit C-4 and K-3: how old the last 15-minute check and the last full scan are, whatever the wall clock did. */
class CheckAgeTest {
    private val minute = 60_000L
    private val day = 24 * 60 * minute
    private val now = ClockNow(wallMs = 1_800_000_000_000, elapsedMs = 10 * day, boot = 7)

    private fun ranAgo(
        ms: Long,
        boot: Int = 7,
        wallShift: Long = 0,
    ) = CheckStamp(wallMs = now.wallMs - ms + wallShift, elapsedMs = now.elapsedMs - ms, boot = boot)

    @Test
    fun periodic_check_overdue_after_three_periods() {
        assertFalse(CheckAge.overdue(ranAgo(10 * minute), now, CheckAge.PERIODIC_BOUND_MS))
        assertTrue(CheckAge.overdue(ranAgo(46 * minute), now, CheckAge.PERIODIC_BOUND_MS))
        assertTrue("never ran", CheckAge.overdue(null, now, CheckAge.PERIODIC_BOUND_MS))
        assertTrue("no clock", CheckAge.overdue(ranAgo(minute), null, CheckAge.PERIODIC_BOUND_MS))
    }

    @Test
    fun same_boot_ages_by_the_monotonic_clock_whatever_the_wall_clock_did() {
        // The wall clock set back a year after a check 50 min ago: still 50 min old.
        assertTrue(CheckAge.overdue(ranAgo(50 * minute, wallShift = 365 * day), now, CheckAge.PERIODIC_BOUND_MS))
        // The wall clock set forward a year after a check 5 min ago: still 5 min old.
        assertFalse(CheckAge.overdue(ranAgo(5 * minute, wallShift = -365 * day), now, CheckAge.PERIODIC_BOUND_MS))
    }

    @Test
    fun another_boot_ages_by_the_wall_clock_and_a_time_in_the_future_is_stale() {
        val otherBoot = CheckStamp(wallMs = now.wallMs - 10 * minute, elapsedMs = 5 * day, boot = 6)
        assertFalse(CheckAge.overdue(otherBoot, now, CheckAge.PERIODIC_BOUND_MS))
        val future = otherBoot.copy(wallMs = now.wallMs + 365 * day)
        assertTrue("a last run in the future is not fresh", CheckAge.overdue(future, now, CheckAge.PERIODIC_BOUND_MS))
        val unknownBoot = CheckStamp(wallMs = now.wallMs + 365 * day, elapsedMs = now.elapsedMs, boot = -1)
        assertTrue(CheckAge.overdue(unknownBoot, now.copy(boot = -1), CheckAge.PERIODIC_BOUND_MS))
    }

    @Test
    fun weekly_scan_overdue_after_eight_days_or_in_the_future() {
        assertFalse(CheckAge.wallOverdue(now.wallMs - 2 * day, now, CheckAge.WEEKLY_BOUND_MS))
        assertTrue(CheckAge.wallOverdue(now.wallMs - 9 * day, now, CheckAge.WEEKLY_BOUND_MS))
        assertTrue(CheckAge.wallOverdue(now.wallMs + 30 * day, now, CheckAge.WEEKLY_BOUND_MS))
        assertTrue(CheckAge.wallOverdue(null, now, CheckAge.WEEKLY_BOUND_MS))
        assertTrue(CheckAge.wallOverdue(now.wallMs, null, CheckAge.WEEKLY_BOUND_MS))
    }

    /**
     * Audit K-1: the clock set back can leave the periodic work scheduled a year ahead. At every app open it is
     * enqueued again (its schedule reset) when the last run is in the future, overdue or unknown; never when fresh.
     */
    @Test
    fun periodic_work_is_enqueued_again_when_its_last_run_is_in_the_future_or_late() {
        assertFalse(PeriodicRescue.needed(ranAgo(10 * minute), now))
        assertTrue(PeriodicRescue.needed(ranAgo(2 * 60 * minute), now))
        assertTrue(PeriodicRescue.needed(null, now))
        val future = CheckStamp(wallMs = now.wallMs + 365 * day, elapsedMs = 0, boot = 6)
        assertTrue(PeriodicRescue.needed(future, now))
        // The clock or the time zone changed: always.
        assertTrue(PeriodicRescue.needed(ranAgo(minute), now, clockChanged = true))
    }
}
