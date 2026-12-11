// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.filter.RestartPolicy.Decision.GIVE_UP
import io.github.egt17baa.egtkorin.filter.RestartPolicy.Decision.RESTART
import org.junit.Assert.assertEquals
import org.junit.Test

class RestartPolicyTest {
    @Test
    fun `restart_policy_gives_up_after_three_in_ten_minutes - three restarts, then the fourth failure gives up`() {
        val clock = TestClock()
        val policy = RestartPolicy(clock)

        val decisions =
            List(4) {
                clock.now += 60_000
                policy.onFailure()
            }

        assertEquals(listOf(RESTART, RESTART, RESTART, GIVE_UP), decisions)
    }

    @Test
    fun `restart_policy_window - failures older than ten minutes no longer count`() {
        val clock = TestClock()
        val policy = RestartPolicy(clock)
        repeat(3) { assertEquals(RESTART, policy.onFailure()) }

        clock.now += RestartPolicy.WINDOW_MS

        assertEquals(RESTART, policy.onFailure())
    }
}
