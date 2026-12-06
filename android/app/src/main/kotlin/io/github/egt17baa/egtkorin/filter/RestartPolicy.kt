// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

/**
 * When the filter thread fails (spec Plan 4 §6.4): restart it up to [MAX_RESTARTS] times within
 * [WINDOW_MS]; the next failure inside that window gives up. [clock] is in milliseconds.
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

    companion object {
        const val MAX_RESTARTS = 3
        const val WINDOW_MS = 10L * 60 * 1000
    }
}
