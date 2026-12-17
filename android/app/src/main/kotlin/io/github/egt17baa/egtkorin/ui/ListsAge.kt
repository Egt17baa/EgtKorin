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
}

/** Age of the installed lists (spec Plan 4 §8: warn when they are older than 7 days). */
object ListsAge {
    const val STALE_AFTER_SECONDS = 7L * 24 * 60 * 60

    /**
     * Lists generated at [installedAtUnix] (seconds) are stale at [nowMs]. Unknown (null) is stale too: an age that
     * cannot be read is never taken as current (general audit A-I1).
     */
    fun isStale(
        installedAtUnix: Long?,
        nowMs: Long,
    ): Boolean = installedAtUnix == null || nowMs / MILLIS - installedAtUnix > STALE_AFTER_SECONDS

    /** [isStale] split into its two cases. */
    fun state(
        installedAtUnix: Long?,
        nowMs: Long,
    ): ListsAgeState =
        when {
            installedAtUnix == null -> ListsAgeState.UNKNOWN
            isStale(installedAtUnix, nowMs) -> ListsAgeState.OLD
            else -> ListsAgeState.CURRENT
        }

    private const val MILLIS = 1000L
}
