// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Test

/** One app's budget: 90 s and 512 MiB of DEX for the whole app, timed by the caller's clock. */
class AppBudgetTest {
    @Test
    fun defaults_are_the_spec_values_for_one_app() {
        val budget = AppBudget(clock = { 0L })

        assertEquals(90_000L, AppBudget.TIME_MS)
        assertEquals(512L * 1024 * 1024, AppBudget.DEX_BYTES)
        assertEquals(AppBudget.TIME_MS, budget.remainingMs())
        assertEquals(AppBudget.DEX_BYTES, budget.remainingDex())
    }

    @Test
    fun elapsed_time_is_measured_by_the_caller_from_creation() {
        var now = 1_000_000L
        val budget = AppBudget(clock = { now })

        now += 30_000
        assertEquals(60_000L, budget.remainingMs())
        now += 59_999
        assertEquals(1L, budget.remainingMs())
        now += 1
        assertEquals(0L, budget.remainingMs())
        now += 5_000
        assertEquals("never below 0", 0L, budget.remainingMs())
    }

    @Test
    fun a_clock_that_goes_back_spends_nothing_and_never_adds_time() {
        var now = 500L
        val budget = AppBudget(totalMs = 10_000, clock = { now })

        now = 100L
        assertEquals(10_000L, budget.remainingMs())
    }

    @Test
    fun dex_is_spent_with_a_floor_of_zero() {
        val budget = AppBudget(dexBytes = 100, clock = { 0L })

        budget.spendDex(40)
        assertEquals(60L, budget.remainingDex())
        // The engine's probe byte: a call given 60 may report 61.
        budget.spendDex(61)
        assertEquals(0L, budget.remainingDex())
        budget.spendDex(-5)
        assertEquals("a negative count spends nothing", 0L, budget.remainingDex())
    }
}
