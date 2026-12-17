// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Process
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities

/** General audit A-M2: the VPN network's loss is told to the runner, not only remembered. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class VpnNetworkWatchTest {
    private val cm =
        (RuntimeEnvironment.getApplication() as Context).getSystemService(ConnectivityManager::class.java)

    private val vpnCaps =
        ShadowNetworkCapabilities.newInstance().also {
            shadowOf(it).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
        }

    @Test
    fun `losing the last vpn network is told once, after being ready`() {
        var ready = 0
        var lost = 0
        val watch = VpnNetworkWatch(cm, Process.myUid(), onReady = { ready++ }, onLost = { lost++ })
        watch.start()
        val callback = shadowOf(cm).networkCallbacks.single()
        val a = ShadowNetwork.newInstance(101)
        val b = ShadowNetwork.newInstance(102)

        callback.onCapabilitiesChanged(a, vpnCaps)
        callback.onCapabilitiesChanged(b, vpnCaps)
        assertTrue(watch.ready)
        assertEquals(1, ready)

        callback.onLost(a)
        assertTrue("another VPN network is still up", watch.ready)
        assertEquals(0, lost)
        callback.onLost(b)
        assertFalse(watch.ready)
        assertEquals(1, lost)
        callback.onLost(b)
        assertEquals("told once", 1, lost)

        callback.onCapabilitiesChanged(a, vpnCaps)
        assertTrue(watch.ready)
        assertEquals(2, ready)
    }
}
