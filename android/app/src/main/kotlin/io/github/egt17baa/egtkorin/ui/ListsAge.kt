// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

/** Age of the installed lists (spec Plan 4 §8: warn when they are older than 7 days). */
object ListsAge {
    const val STALE_AFTER_SECONDS = 7L * 24 * 60 * 60

    /** Lists generated at [installedAtUnix] (seconds) are stale at [nowMs]; unknown (null) is not stale. */
    fun isStale(
        installedAtUnix: Long?,
        nowMs: Long,
    ): Boolean = installedAtUnix != null && nowMs / MILLIS - installedAtUnix > STALE_AFTER_SECONDS

    private const val MILLIS = 1000L
}
