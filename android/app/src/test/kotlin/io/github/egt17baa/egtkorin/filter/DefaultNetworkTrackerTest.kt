// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.net.NetworkCapabilities.TRANSPORT_CELLULAR
import android.net.NetworkCapabilities.TRANSPORT_WIFI
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

/**
 * On Android 17 the default network the app sees is its own VPN, whose link properties may not change when
 * the physical network underneath does (Wi-Fi to cellular, a new DNS server): «Operador» must follow the
 * physical networks themselves (re-review of 02762e3, Important #1).
 */
class DefaultNetworkTrackerTest {
    private val wifiDns = network("192.168.1.1")
    private val cellDns = network("10.177.0.34")
    private val tunnel = network(VpnConfig.DNS_V4)
    private val tunnelStrict = network(VpnConfig.DNS_V4, strict = true)

    private fun wifi(
        dns: DefaultNetwork? = wifiDns,
        validated: Boolean = true,
    ) = NetworkCandidate(setOf(TRANSPORT_WIFI), vpn = false, internet = true, validated = validated, dns = dns)

    private fun cell(dns: DefaultNetwork? = cellDns) =
        NetworkCandidate(setOf(TRANSPORT_CELLULAR), vpn = false, internet = true, validated = true, dns = dns)

    // Which physical network is under our VPN.

    @Test
    fun `the network sharing the VPN's transport wins`() {
        assertEquals(wifiDns, underlyingAmong(setOf(TRANSPORT_WIFI), listOf(cell(), wifi())))
        assertEquals(cellDns, underlyingAmong(setOf(TRANSPORT_CELLULAR), listOf(wifi(), cell())))
    }

    @Test
    fun `validated networks come first among those sharing the transport`() {
        val portal = wifi(dns = network("192.168.50.1"), validated = false)

        assertEquals(wifiDns, underlyingAmong(setOf(TRANSPORT_WIFI), listOf(portal, wifi())))
    }

    @Test
    fun `no shared transport - any non-VPN network with internet and DNS (Minor 1)`() {
        assertEquals(cellDns, underlyingAmong(emptySet(), listOf(cell())))
    }

    @Test
    fun `VPNs, networks without internet and networks without DNS are never chosen`() {
        val vpn = NetworkCandidate(setOf(TRANSPORT_WIFI), vpn = true, internet = true, validated = true, dns = wifiDns)
        val local =
            NetworkCandidate(setOf(TRANSPORT_WIFI), vpn = false, internet = false, validated = false, dns = wifiDns)

        assertNull(underlyingAmong(setOf(TRANSPORT_WIFI), listOf(vpn, local, wifi(dns = network()), wifi(dns = null))))
    }

    // Recomputing while the default network is our VPN.

    @Test
    fun `a physical switch under our VPN moves the operator's DNS and keeps the strict bypass`() {
        val tracker = DefaultNetworkTracker()
        tracker.onDefault(tunnelStrict, getter = null, vpn = true, underlying = wifiDns)

        val after = tracker.onPhysicalChange(underlying = cellDns)

        assertEquals(listOf("10.177.0.34:53"), after?.operatorDns)
        assertTrue(after?.privateDnsStrict == true)
        assertEquals(after, tracker.value)
    }

    @Test
    fun `physical changes do not matter while the default network is physical`() {
        val tracker = DefaultNetworkTracker()
        tracker.onDefault(wifiDns, getter = null, vpn = false, underlying = null)

        assertNull(tracker.onPhysicalChange(underlying = cellDns))
        assertEquals(listOf("192.168.1.1:53"), tracker.value.operatorDns)
    }

    @Test
    fun `nothing reported yet - physical changes are ignored`() {
        assertNull(DefaultNetworkTracker().onPhysicalChange(underlying = cellDns))
    }

    @Test
    fun `the physical network is lost and none replaces it - the last DNS stays`() {
        val tracker = DefaultNetworkTracker()
        tracker.onDefault(tunnel, getter = null, vpn = true, underlying = wifiDns)

        tracker.onPhysicalChange(underlying = null)

        assertEquals(listOf("192.168.1.1:53"), tracker.value.operatorDns)
    }

    private fun network(
        vararg dns: String,
        strict: Boolean = false,
    ) = DefaultNetwork.of(
        dns.map(InetAddress::getByName),
        privateDnsActive = strict,
        privateDnsServerName = if (strict) "dns.google" else null,
    )
}
