// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.Looper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PackageChangeReceiverTest {
    private val context: Application = RuntimeEnvironment.getApplication()
    private val events = mutableListOf<PackageEvent>()
    private val receiver = PackageChangeReceiver { events += it }

    private fun intent(
        action: String,
        name: String = "com.example.app",
    ) = Intent(action, Uri.fromParts("package", name, null))

    @Test
    fun receiver_maps_actions_to_events() {
        receiver.onReceive(context, intent(Intent.ACTION_PACKAGE_ADDED, "com.example.new"))
        receiver.onReceive(context, intent(Intent.ACTION_PACKAGE_REPLACED, "com.example.updated"))
        receiver.onReceive(context, intent(Intent.ACTION_PACKAGE_FULLY_REMOVED, "com.example.gone"))
        receiver.onReceive(context, intent(Intent.ACTION_PACKAGE_CHANGED, "com.example.other"))
        receiver.onReceive(context, Intent(Intent.ACTION_PACKAGE_ADDED)) // no package named
        receiver.onReceive(context, null)

        assertEquals(
            listOf(
                PackageEvent.Changed("com.example.new"),
                PackageEvent.Changed("com.example.updated"),
                PackageEvent.Removed("com.example.gone"),
            ),
            events,
        )
    }

    @Test
    fun added_with_replacing_is_ignored() {
        receiver.onReceive(context, intent(Intent.ACTION_PACKAGE_ADDED).putExtra(Intent.EXTRA_REPLACING, true))

        assertTrue(events.isEmpty())
    }

    @Test
    fun receiver_exception_is_contained() {
        val failing = PackageChangeReceiver { error("event flow broken") }

        failing.onReceive(context, intent(Intent.ACTION_PACKAGE_REPLACED))

        // No exception reached the caller; a later event still goes through a working receiver.
        receiver.onReceive(context, intent(Intent.ACTION_PACKAGE_REPLACED))
        assertEquals(listOf(PackageEvent.Changed("com.example.app")), events)
    }

    @Test
    fun filter_is_the_three_package_actions_with_package_uris() {
        val filter = PackageChangeReceiver.filter()

        assertEquals(
            setOf(Intent.ACTION_PACKAGE_ADDED, Intent.ACTION_PACKAGE_REPLACED, Intent.ACTION_PACKAGE_FULLY_REMOVED),
            (0 until filter.countActions()).map(filter::getAction).toSet(),
        )
        assertEquals(listOf("package"), (0 until filter.countDataSchemes()).map(filter::getDataScheme))
    }

    @Test
    fun registered_receiver_gets_package_broadcasts() {
        PackageChangeReceiver.register(context, receiver)

        context.sendBroadcast(intent(Intent.ACTION_PACKAGE_FULLY_REMOVED, "com.example.gone"))
        shadowOf(Looper.getMainLooper()).idle()

        assertEquals(listOf(PackageEvent.Removed("com.example.gone")), events)
        context.unregisterReceiver(receiver)
    }
}
