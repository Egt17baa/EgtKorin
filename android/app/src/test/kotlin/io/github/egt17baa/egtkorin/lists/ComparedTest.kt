// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.ui.ListsAge
import org.junit.Assert.assertEquals
import org.junit.Test

/** A stored match always stays; «not in the list» is said only of the list of now, and not of an old one. */
class ComparedTest {
    private val at = 1_796_000_000L
    private val now = (at + 3600) * 1000

    private fun check(
        expected: Compared,
        matched: Boolean?,
        rowAt: Long?,
        installedAt: Long?,
        nowMs: Long = now,
    ) = assertEquals("$matched $rowAt $installedAt $nowMs", expected, comparedWith(matched, rowAt, installedAt, nowMs))

    @Test
    fun a_match_stays_whatever_the_list_of_now() {
        val past = (at + 2 * ListsAge.STALE_AFTER_SECONDS) * 1000
        for (rowAt in listOf(at, null)) {
            for (installed in listOf(at, at + 1, null)) {
                check(Compared.MATCH, true, rowAt, installed)
                check(Compared.MATCH, true, rowAt, installed, past)
                check(Compared.MATCH, true, rowAt, installed, 0)
            }
        }
    }

    @Test
    fun not_in_the_list_is_said_only_of_the_list_of_now() {
        check(Compared.NONE, false, at, at)
        check(Compared.NOT_COMPARED, false, at, at + 1)
        check(Compared.NOT_COMPARED, false, at + 1, at)
        check(Compared.NOT_COMPARED, false, at, null)
        check(Compared.NOT_COMPARED, false, null, at)
        check(Compared.NOT_COMPARED, false, null, null)
    }

    @Test
    fun not_in_an_old_list_or_one_dated_after_the_clock_says_nothing() {
        val lastCurrent = (at + ListsAge.STALE_AFTER_SECONDS) * 1000 + 999
        check(Compared.NONE, false, at, at, lastCurrent)
        check(Compared.NOT_COMPARED, false, at, at, lastCurrent + 1)
        val earliest = (at - ListsAge.MAX_FUTURE_SECONDS) * 1000
        check(Compared.NONE, false, at, at, earliest)
        check(Compared.NOT_COMPARED, false, at, at, earliest - 1000)
    }

    @Test
    fun what_was_not_compared_is_never_none() {
        for (rowAt in listOf(at, null)) {
            for (installed in listOf(at, null)) check(Compared.NOT_COMPARED, null, rowAt, installed)
        }
    }
}
