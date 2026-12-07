// SPDX-License-Identifier: Apache-2.0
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
