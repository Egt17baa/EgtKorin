// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import java.net.Inet6Address
import java.net.InetAddress

/** The part of `VpnService.Builder` the tunnel uses, so its configuration can be tested on the JVM. */
interface TunBuilder {
    fun addAddress(
        address: String,
        prefixLength: Int,
    )

    fun addRoute(
        address: String,
        prefixLength: Int,
    )

    fun addDnsServer(address: String)

    fun setMtu(mtu: Int)

    fun allowFamily(ipv6: Boolean)

    fun addDisallowedApplication(packageName: String)

    /** Whether the VPN network counts as metered (`VpnService.Builder.setMetered`). */
    fun setMetered(metered: Boolean)
}

/**
 * The DNS-only tunnel (spec Plan 4 §6.3; addresses and MTU documented in docs/android.md, "Filtro DNS").
 * The tunnel has one private address per family and a virtual DNS server, and routes **only** the
 * virtual DNS addresses: all other traffic stays outside the VPN.
 */
object VpnConfig {
    /** 10.111.222.0/24 is rarely used by home or mobile networks (most use 192.168.x, 10.0.x or 10.1.x). */
    const val INTERFACE_V4 = "10.111.222.2"
    const val DNS_V4 = "10.111.222.1"

    /** Unique local address (RFC 4193) with the fixed global id `6b:6f72:696e` ("korin"). */
    const val INTERFACE_V6 = "fd6b:6f72:696e:1::2"
    const val DNS_V6 = "fd6b:6f72:696e:1::1"

    /**
     * 1500: an EDNS0 reply of 1232 bytes plus the IPv6 (40) and UDP (8) headers is 1280, so no normal
     * reply is truncated or fragmented inside the tunnel.
     */
    const val MTU = 1500

    private const val HOST_V4 = 32
    private const val HOST_V6 = 128

    /**
     * Configures [builder]. The app's own package ([packageName]) is excluded from the VPN, so the
     * engine's upstream sockets (and the list downloads) never loop back into the tunnel, also under
     * "Block connections without VPN" (the VPN app itself is always exempt there): no `protect()` call
     * is needed. The VPN is not metered (Android 10+ would otherwise mark every network as metered
     * while the filter is on).
     */
    fun applyTo(
        builder: TunBuilder,
        packageName: String,
    ) {
        builder.setMtu(MTU)
        builder.addAddress(INTERFACE_V4, HOST_V4)
        builder.addRoute(DNS_V4, HOST_V4)
        builder.addDnsServer(DNS_V4)
        builder.addAddress(INTERFACE_V6, HOST_V6)
        builder.addRoute(DNS_V6, HOST_V6)
        builder.addDnsServer(DNS_V6)
        // Families stay usable outside the tunnel even if a device refuses one of the addresses above.
        builder.allowFamily(ipv6 = false)
        builder.allowFamily(ipv6 = true)
        builder.addDisallowedApplication(packageName)
        builder.setMetered(false)
    }

    // Numeric literals: getByName parses them without any DNS lookup.
    private val tunnelAddresses: Set<InetAddress> =
        setOf(INTERFACE_V4, DNS_V4, INTERFACE_V6, DNS_V6).mapTo(mutableSetOf(), InetAddress::getByName)

    /** True if [address] is one of the tunnel's own addresses (never a usable upstream resolver). */
    fun isTunnelAddress(address: InetAddress): Boolean = address in tunnelAddresses

    /** `ip:53`, IPv6 in brackets and without a scope id, as the engine's `upstream` expects. */
    fun dnsEndpoint(address: InetAddress): String =
        if (address is Inet6Address) {
            "[${address.hostAddress.orEmpty().substringBefore('%')}]:53"
        } else {
            "${address.hostAddress}:53"
        }
}
