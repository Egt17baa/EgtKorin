// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Who runs the watch (spec Plan 5b §5.4, the user's decision 3). */
class WatchPlanTest {
    @Suppress("LongParameterList") // One parameter per input of the plan.
    private fun owner(
        enabled: Boolean = true,
        access: Boolean = true,
        realtime: Boolean = true,
        realtimeSupported: Boolean = true,
        filterRunning: Boolean = false,
        filterStuck: Boolean = false,
    ) = WatchPlan.owner(enabled, access, realtime, realtimeSupported, filterRunning, filterStuck)

    @Test
    fun owner_filter_when_filter_running_and_realtime() {
        assertEquals(WatchOwner.FILTER, owner(filterRunning = true))
    }

    @Test
    fun owner_service_when_filter_off() {
        assertEquals(WatchOwner.SERVICE, owner(filterRunning = false))
    }

    @Test
    fun owner_periodic_when_realtime_off_or_unsupported() {
        for (running in listOf(true, false)) {
            assertEquals(WatchOwner.PERIODIC_ONLY, owner(realtime = false, filterRunning = running))
            assertEquals(WatchOwner.PERIODIC_ONLY, owner(realtimeSupported = false, filterRunning = running))
        }
    }

    @Test
    fun owner_none_when_module_off_or_no_access() {
        for (running in listOf(true, false)) {
            assertEquals(WatchOwner.NONE, owner(enabled = false, filterRunning = running))
            assertEquals(WatchOwner.NONE, owner(access = false, filterRunning = running))
            assertEquals(WatchOwner.NONE, owner(enabled = false, realtime = false, filterRunning = running))
        }
    }

    @Test
    fun stuck_filter_hands_watch_to_service() {
        assertEquals(WatchOwner.SERVICE, owner(filterRunning = true, filterStuck = true))
    }

    @Test
    fun realtime_only_on_measured_versions() {
        // Director decisions 6 §14 (I4), §15: an allow-list; an SDK not measured, future ones included, has none.
        assertEquals(setOf(34, 35, 36, 37), RealtimeSupport.MEASURED_SDKS)
        assertFalse("a future SDK", RealtimeSupport.supported(38))
        for (sdk in 34..40) {
            assertEquals("$sdk", sdk in RealtimeSupport.MEASURED_SDKS, RealtimeSupport.supported(sdk))
        }
        assertTrue(RealtimeSupport.supported(sdk = 35, measured = setOf(35)))
        assertFalse(RealtimeSupport.supported(sdk = 36, measured = setOf(35)))
        assertFalse(RealtimeSupport.supported(sdk = 99, measured = setOf(34, 35)))
    }
}
