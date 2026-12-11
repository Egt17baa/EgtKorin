// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowConnectivityManager
import org.robolectric.shadows.ShadowNetworkCapabilities
import java.net.InetAddress

/** The wiring of [PrivateDnsMonitor] around [DefaultNetworkTracker] (follow-up 3 re-review, Minors A and B). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PrivateDnsMonitorTest {
    private lateinit var cm: ConnectivityManager

    /** The active network is a Wi-Fi network with Internet whose DNS server is `192.0.2.53`. */
    @Before
    fun setUp() {
        val context = RuntimeEnvironment.getApplication() as Context
        cm = context.getSystemService(ConnectivityManager::class.java)
        val network = checkNotNull(cm.activeNetwork)
        val caps =
            ShadowNetworkCapabilities.newInstance().also {
                shadowOf(it).addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            }
        shadowOf(cm).setNetworkCapabilities(network, caps)
        // addDnsServer is hidden from apps; Robolectric runs the platform's own class, which has it.
        val lp = LinkProperties()
        LinkProperties::class.java
            .getMethod("addDnsServer", InetAddress::class.java)
            .invoke(lp, InetAddress.getByName("192.0.2.53"))
        shadowOf(cm).setLinkProperties(network, lp)
    }

    @Test
    @Config(shadows = [FailingPhysicalRegistration::class])
    fun `initial_read_runs_even_if_physical_registration_fails - each start step is contained on its own (B)`() {
        val monitor = PrivateDnsMonitor(cm)

        monitor.start()

        assertEquals(listOf("192.0.2.53:53"), monitor.network.value.operatorDns)
    }

    @Test
    @Config(shadows = [FailingDefaultRegistration::class])
    fun `physical_registration_runs_even_if_default_registration_fails - and so does the initial read (B)`() {
        val monitor = PrivateDnsMonitor(cm)

        monitor.start()

        assertEquals("the physical networks callback", 1, shadowOf(cm).networkCallbacks.size)
        assertEquals(listOf("192.0.2.53:53"), monitor.network.value.operatorDns)
    }

    @Test
    fun `monitor_publishes_the_trackers_value - the tracker is the only owner of what is published (A)`() {
        val tracker = DefaultNetworkTracker()
        val monitor = PrivateDnsMonitor(cm, tracker)
        monitor.start()
        assertEquals(listOf("192.0.2.53:53"), monitor.network.value.operatorDns)

        val moved = DefaultNetwork(listOf("198.51.100.1:53"))
        tracker.onDefault(moved, getter = null, vpn = false, underlying = null)

        assertEquals(moved, monitor.network.value)
    }

    // Spec 5b §6 M11: the strict private DNS warning used to stay after the default network was lost, so the
    // screen said that Android sends DNS elsewhere while there was no network at all.
    @Test
    fun `strict_private_dns_warning_cleared_when_default_network_lost - the operator's DNS stays`() {
        val tracker = DefaultNetworkTracker()
        val monitor = PrivateDnsMonitor(cm, tracker)
        monitor.start()
        val strict = DefaultNetwork(listOf("192.0.2.53:53"), privateDnsStrict = true)
        tracker.onDefault(strict, getter = null, vpn = false, underlying = null)
        assertTrue(monitor.network.value.privateDnsStrict)

        val network = checkNotNull(cm.activeNetwork)
        shadowOf(cm).networkCallbacks.forEach { it.onLost(network) }

        assertFalse("no network, no bypass", monitor.network.value.privateDnsStrict)
        val dns = monitor.network.value.operatorDns
        assertEquals("one reload per network switch, as before", listOf("192.0.2.53:53"), dns)
    }
}

/** A connectivity manager that refuses one more network request, as Android does past its per-app limit. */
@Implements(ConnectivityManager::class)
class FailingPhysicalRegistration : ShadowConnectivityManager() {
    @Implementation
    override fun registerNetworkCallback(
        request: NetworkRequest,
        networkCallback: ConnectivityManager.NetworkCallback,
    ): Unit = throw UnsupportedOperationException("too many network requests")
}

/** A connectivity manager that refuses the default network callback. */
@Implements(ConnectivityManager::class)
class FailingDefaultRegistration : ShadowConnectivityManager() {
    @Implementation
    override fun registerDefaultNetworkCallback(networkCallback: ConnectivityManager.NetworkCallback): Unit =
        throw UnsupportedOperationException("too many network requests")
}
