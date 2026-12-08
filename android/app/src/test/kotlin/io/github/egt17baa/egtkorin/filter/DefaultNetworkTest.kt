// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.InetAddress

/**
 * What the default network monitor publishes after a link-properties callback. CI on Android 17 without
 * ACCESS_LOCAL_NETWORK: the app read the network's DNS (10.0.2.3) with getLinkProperties, yet «Operador»
 * fell back to Quad9, so the callback's own link properties carried no usable DNS.
 */
class DefaultNetworkTest {
    private val emulatorDns = network("10.0.2.3")
    private val none = network()

    @Test
    fun `a callback without DNS servers uses the ones the getter reports for that network`() {
        val next = DefaultNetwork.next(previous = emulatorDns, callback = none, getter = emulatorDns, vpn = false)

        assertEquals(listOf("10.0.2.3:53"), next.operatorDns)
    }

    @Test
    fun `without the getter's view the callback's value stands`() {
        val next = DefaultNetwork.next(previous = emulatorDns, callback = none, getter = null, vpn = false)

        assertEquals(emptyList<String>(), next.operatorDns)
    }

    @Test
    fun `a callback with DNS servers is used as it is`() {
        val other = network("192.168.1.1")

        val next = DefaultNetwork.next(previous = emulatorDns, callback = other, getter = emulatorDns, vpn = false)

        assertEquals(listOf("192.168.1.1:53"), next.operatorDns)
    }

    @Test
    fun `a VPN network reported as default is ignored - the physical network's values stay`() {
        val tunnel = network(VpnConfig.DNS_V4)

        val next = DefaultNetwork.next(previous = emulatorDns, callback = tunnel, getter = tunnel, vpn = true)

        assertEquals(emulatorDns, next)
    }

    @Test
    fun `no DNS anywhere - empty, so the Quad9 stand-in and its notice apply`() {
        val next = DefaultNetwork.next(previous = none, callback = none, getter = none, vpn = false)

        assertEquals(emptyList<String>(), next.operatorDns)
    }

    private fun network(vararg dns: String) =
        DefaultNetwork.of(dns.map(InetAddress::getByName), privateDnsActive = false, privateDnsServerName = null)
}
