// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.content.Intent
import android.os.BatteryManager
import android.os.PowerManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** When the phone can take the large files: the charger in, no battery saver, and not warm. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LargeFilePowerTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val power = LargeFilePower(context)

    @Suppress("DEPRECATION") // The only way to set what the system keeps.
    private fun plug(plugged: Int) =
        context.sendStickyBroadcast(
            Intent(Intent.ACTION_BATTERY_CHANGED).putExtra(BatteryManager.EXTRA_PLUGGED, plugged),
        )

    @Test
    fun only_plugged_in_cool_and_without_battery_saver() {
        assertFalse("not known", power.allows())
        assertEquals(LargeStop.UNPLUGGED, power.stop(charging = true))
        assertNull("on the battery", power.stop(charging = false))
        plug(BatteryManager.BATTERY_PLUGGED_USB)
        assertTrue(power.allows())

        val manager = shadowOf(context.getSystemService(PowerManager::class.java))
        val heat =
            mapOf(
                PowerManager.THERMAL_STATUS_NONE to true,
                PowerManager.THERMAL_STATUS_LIGHT to true,
                PowerManager.THERMAL_STATUS_MODERATE to false,
                PowerManager.THERMAL_STATUS_SEVERE to false,
            )
        for ((status, allowed) in heat) {
            manager.setCurrentThermalStatus(status)
            assertEquals("$status", allowed, power.allows())
            assertEquals(LargeStop.HOT.takeUnless { allowed }, power.stop(charging = false))
        }
        manager.setCurrentThermalStatus(PowerManager.THERMAL_STATUS_NONE)
        manager.setIsPowerSaveMode(true)
        assertFalse(power.allows())
        assertEquals(LargeStop.SAVER, power.stop(charging = false))
        manager.setIsPowerSaveMode(false)
        plug(0)
        assertFalse(power.allows())
    }
}
