// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowConnectivityManager
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities
import org.robolectric.util.ReflectionHelpers
import org.robolectric.util.ReflectionHelpers.ClassParameter

/** Whether another app's VPN is connected: what is not known to be ours is another's ([OtherVpn]). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OtherVpnTest {
    private val cm =
        (RuntimeEnvironment.getApplication() as Context).getSystemService(ConnectivityManager::class.java)

    private fun network(
        id: Int,
        transport: Int,
        owner: Int? = null,
    ) {
        val caps = ShadowNetworkCapabilities.newInstance()
        shadowOf(caps).addTransportType(transport)
        owner?.let {
            ReflectionHelpers.callInstanceMethod<Any>(caps, "setOwnerUid", ClassParameter.from(Int::class.java, it))
        }
        val network = ShadowNetwork.newInstance(id)
        shadowOf(cm).addNetwork(network, null)
        shadowOf(cm).setNetworkCapabilities(network, caps)
    }

    @Test
    fun `a VPN is another's unless it is known to be ours`() {
        val other = OtherVpn(cm, OWN)
        network(1, NetworkCapabilities.TRANSPORT_WIFI)
        assertEquals("no VPN", false, other.connected())
        network(2, NetworkCapabilities.TRANSPORT_VPN, owner = OWN)
        assertEquals("our own, going away", false, other.connected())
        network(3, NetworkCapabilities.TRANSPORT_VPN)
        assertEquals("whose it is is not told, nor that it has internet", true, other.connected())
    }

    @Test
    @Config(shadows = [Unreadable::class])
    fun `networks that cannot be read are not «none»`() {
        assertNull(OtherVpn(cm, OWN).connected())
        assertNull(OtherVpn(null, OWN).connected())
    }

    @Implements(ConnectivityManager::class)
    class Unreadable : ShadowConnectivityManager() {
        @Implementation
        override fun getAllNetworks() = throw SecurityException("not allowed")
    }

    private companion object {
        const val OWN = 10_123
    }
}
