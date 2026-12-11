// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

/**
 * What the default network monitor publishes after a link-properties report. Seen on Android 17 in CI: the
 * app's default network callback reports the app's own VPN (it is excluded from it), whose DNS servers are
 * the tunnel's and whose link properties carry the global private DNS state (strict: dns.google); the VPN's
 * capabilities name the physical network underneath. Two separate decisions: the operator's DNS servers,
 * and whether private DNS is strict.
 */
class DefaultNetworkTest {
    private val emulatorDns = network("10.0.2.3")
    private val none = network()
    private val tunnel = network(VpnConfig.DNS_V4)
    private val tunnelStrict = network(VpnConfig.DNS_V4, strict = true)

    // The operator's DNS servers.

    @Test
    fun `a callback without DNS servers uses the ones the getter reports for that network`() {
        val next = DefaultNetwork.next(emulatorDns, reported = none, getter = emulatorDns, vpn = false)

        assertEquals(listOf("10.0.2.3:53"), next.operatorDns)
    }

    @Test
    fun `a physical network with DNS servers is used as it is`() {
        val next = DefaultNetwork.next(emulatorDns, reported = network("192.168.1.1"), getter = null, vpn = false)

        assertEquals(listOf("192.168.1.1:53"), next.operatorDns)
    }

    @Test
    fun `a physical network without DNS anywhere - empty, so the Quad9 stand-in and its notice apply`() {
        val next = DefaultNetwork.next(emulatorDns, reported = none, getter = none, vpn = false)

        assertEquals(emptyList<String>(), next.operatorDns)
    }

    @Test
    fun `our VPN reported as default - the DNS of the network underneath it`() {
        val next = DefaultNetwork.next(none, reported = tunnel, getter = null, vpn = true, underlying = emulatorDns)

        assertEquals(listOf("10.0.2.3:53"), next.operatorDns)
    }

    @Test
    fun `our VPN reported as default without a known network underneath - the previous DNS stays`() {
        val next = DefaultNetwork.next(emulatorDns, reported = tunnel, getter = null, vpn = true, underlying = null)

        assertEquals(listOf("10.0.2.3:53"), next.operatorDns)
    }

    @Test
    fun `unknown capabilities and no DNS - the previous DNS stays`() {
        val next = DefaultNetwork.next(emulatorDns, reported = tunnel, getter = tunnel, vpn = null)

        assertEquals(listOf("10.0.2.3:53"), next.operatorDns)
    }

    @Test
    fun `unknown capabilities with DNS servers - they are used`() {
        val next = DefaultNetwork.next(emulatorDns, reported = network("192.168.1.1"), getter = null, vpn = null)

        assertEquals(listOf("192.168.1.1:53"), next.operatorDns)
    }

    // Whether private DNS is strict: always the reported network's own state, VPN or not.

    @Test
    fun `strict private DNS reported on our VPN is a bypass (regression of e198ff9 on API 37)`() {
        val next = DefaultNetwork.next(emulatorDns, tunnelStrict, getter = null, vpn = true, underlying = null)

        assertTrue(next.privateDnsStrict)
        assertEquals(listOf("10.0.2.3:53"), next.operatorDns)
    }

    @Test
    fun `strict private DNS switched off on our VPN clears the bypass`() {
        val before = emulatorDns.copy(privateDnsStrict = true)

        val next = DefaultNetwork.next(before, reported = tunnel, getter = null, vpn = true, underlying = emulatorDns)

        assertFalse(next.privateDnsStrict)
    }

    @Test
    fun `strict private DNS on a physical network whose DNS comes from the getter is kept`() {
        val strictNoDns = network(strict = true)

        val next = DefaultNetwork.next(none, reported = strictNoDns, getter = emulatorDns, vpn = false)

        assertTrue(next.privateDnsStrict)
        assertEquals(listOf("10.0.2.3:53"), next.operatorDns)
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
