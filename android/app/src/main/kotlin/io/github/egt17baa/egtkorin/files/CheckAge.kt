// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * A reading of the clocks: the wall clock ([wallMs], which the user and the network can set anywhere), the monotonic
 * clock since boot ([elapsedMs], `SystemClock.elapsedRealtime`) and the boot it belongs to ([boot],
 * `Settings.Global.BOOT_COUNT`; -1 when unknown).
 */
data class ClockNow(
    val wallMs: Long,
    val elapsedMs: Long,
    val boot: Int,
)

/** When a check last ran to its end, read on the same three clocks as [ClockNow]. */
data class CheckStamp(
    val wallMs: Long,
    val elapsedMs: Long,
    val boot: Int,
)

/**
 * How old a check is (audit C-4, K-3). Every answer is «overdue» unless the age is known and within the bound: no
 * record, no clock reading, a negative age, or a last run in the future (a wall clock set forward then back) are all
 * overdue, never fresh. Within one known boot the monotonic clock decides, so setting the wall clock back or forward
 * changes nothing; across boots only the wall clock can say.
 */
object CheckAge {
    /** The 15-minute check is overdue after three of its periods without a run. */
    const val PERIODIC_BOUND_MS = 3 * 15 * 60_000L

    /** The weekly full scan is overdue after eight days without a pass that ended. */
    const val WEEKLY_BOUND_MS = 8 * 24 * 60 * 60_000L

    /** A wall time this far ahead of now still counts as now (clocks of different sources disagree a little). */
    private const val FUTURE_TOLERANCE_MS = 60_000L

    fun overdue(
        stamp: CheckStamp?,
        now: ClockNow?,
        boundMs: Long,
    ): Boolean {
        if (stamp == null || now == null) return true
        val sameBoot = stamp.boot >= 0 && stamp.boot == now.boot
        return if (sameBoot) {
            val age = now.elapsedMs - stamp.elapsedMs
            age !in 0..boundMs
        } else {
            wallOverdue(stamp.wallMs, now, boundMs)
        }
    }

    /** [lastMs] is a wall time only (the full scan's end): overdue past [boundMs], and when it is in the future. */
    fun wallOverdue(
        lastMs: Long?,
        now: ClockNow?,
        boundMs: Long,
    ): Boolean {
        if (lastMs == null || now == null) return true
        val age = now.wallMs - lastMs
        return age < -FUTURE_TOLERANCE_MS || age > boundMs
    }
}

/**
 * When the periodic work is enqueued again with a new schedule (audit K-1): WorkManager computes a periodic run from
 * the wall clock, so a clock set back may leave it a year ahead while nothing says so. Whenever the clock or the time
 * zone changed ([clockChanged]), and at every app open when the last run is in the future, overdue or unknown
 * ([CheckAge.overdue]).
 */
object PeriodicRescue {
    fun needed(
        last: CheckStamp?,
        now: ClockNow?,
        clockChanged: Boolean = false,
    ): Boolean = clockChanged || CheckAge.overdue(last, now, CheckAge.PERIODIC_BOUND_MS)
}
