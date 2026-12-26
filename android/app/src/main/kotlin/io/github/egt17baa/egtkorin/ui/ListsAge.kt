// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

/** How old the installed lists are, as the shield and the texts use it (general audit A-I1). */
enum class ListsAgeState {
    /** Known, and at most 7 days old. */
    CURRENT,

    /** Known, and more than 7 days old. */
    OLD,

    /** The date could not be read (or no lists are installed): never taken as current. */
    UNKNOWN,

    /**
     * Dated more than 48 h after the phone's clock (review S-I1: a clock set back, which also refuses every newer list
     * as CLOCK_SKEW): their age cannot be known, never current.
     */
    CLOCK,
}

/** Age of the installed lists (spec Plan 4 §8: warn when they are older than 7 days). */
object ListsAge {
    const val STALE_AFTER_SECONDS = 7L * 24 * 60 * 60

    /** How far after the clock a list may be dated: the bound `ListsUpdater` refuses newer lists by (CLOCK_SKEW). */
    const val MAX_FUTURE_SECONDS = 48L * 60 * 60

    /**
     * Lists generated at [installedAtUnix] (seconds) are stale at [nowMs]. Unknown (null), or dated after the clock
     * ([ListsAgeState.CLOCK]), is stale too: an age that cannot be known is never taken as current (A-I1, S-I1).
     */
    fun isStale(
        installedAtUnix: Long?,
        nowMs: Long,
    ): Boolean = state(installedAtUnix, nowMs) != ListsAgeState.CURRENT

    /**
     * [isStale], but false with no list at all (null): the screens of files say that with a text of its own, and the
     * line of old lists (`check_lists_old`) is not added to it.
     */
    fun isOldList(
        listAtUnix: Long?,
        nowMs: Long,
    ): Boolean = listAtUnix != null && isStale(listAtUnix, nowMs)

    /** [isStale] split into its two cases. */
    fun state(
        installedAtUnix: Long?,
        nowMs: Long,
    ): ListsAgeState =
        when {
            installedAtUnix == null -> ListsAgeState.UNKNOWN
            installedAtUnix - nowMs / MILLIS > MAX_FUTURE_SECONDS -> ListsAgeState.CLOCK
            nowMs / MILLIS - installedAtUnix > STALE_AFTER_SECONDS -> ListsAgeState.OLD
            else -> ListsAgeState.CURRENT
        }

    private const val MILLIS = 1000L
}
