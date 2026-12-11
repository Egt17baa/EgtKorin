// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

/**
 * When the filter thread fails (spec Plan 4 §6.4): restart it up to [MAX_RESTARTS] times within
 * [WINDOW_MS], after [DELAYS_MS] (spaced so a passing cause can go away: final review I3 c); the next
 * failure inside that window gives up. [clock] is in milliseconds.
 */
class RestartPolicy(
    private val clock: () -> Long,
) {
    enum class Decision { RESTART, GIVE_UP }

    private val failures = ArrayDeque<Long>()

    /** Records one failure now and says what to do about it. */
    fun onFailure(): Decision {
        val now = clock()
        while (failures.isNotEmpty() && now - failures.first() >= WINDOW_MS) failures.removeFirst()
        failures.addLast(now)
        // A clock that jumps back never prunes; only the newest entries matter anyway.
        if (failures.size > MAX_RESTARTS + 1) failures.removeFirst()
        return if (failures.size > MAX_RESTARTS) Decision.GIVE_UP else Decision.RESTART
    }

    /** The wait before the restart [onFailure] just allowed: longer for each failure within the window. */
    fun nextDelayMs(): Long = DELAYS_MS[(failures.size - 1).coerceIn(0, DELAYS_MS.lastIndex)]

    companion object {
        /** The waits before the 1st, 2nd and 3rd restart: a passing cause (memory, descriptors) gets time to go. */
        val DELAYS_MS = listOf(1_000L, 10_000L, 60_000L)
        const val MAX_DELAY_MS = 60_000L
        const val MAX_RESTARTS = 3
        const val WINDOW_MS = 10L * 60 * 1000
    }
}
