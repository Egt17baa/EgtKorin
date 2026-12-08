// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

/** A network the app can see, as far as choosing the one under our VPN goes. */
data class NetworkCandidate(
    /** Its physical transports (`NetworkCapabilities.TRANSPORT_*`). */
    val transports: Set<Int>,
    val vpn: Boolean,
    val internet: Boolean,
    val validated: Boolean,
    /** Its DNS servers as [DefaultNetwork.of] reads them; null if its link properties could not be read. */
    val dns: DefaultNetwork?,
)

/**
 * The DNS of the physical network under our VPN: among the non-VPN networks with Internet and DNS servers,
 * those sharing a transport with the VPN first, validated ones first within each group. With no shared
 * transport any of them will do, better than publishing nothing (re-review of 02762e3, Minor 1).
 */
fun underlyingAmong(
    vpnTransports: Set<Int>,
    candidates: List<NetworkCandidate>,
): DefaultNetwork? =
    candidates
        .filter { !it.vpn && it.internet && it.dns?.operatorDns?.isNotEmpty() == true }
        .sortedWith(
            compareByDescending<NetworkCandidate> { c -> c.transports.any { it in vpnTransports } }
                .thenByDescending { it.validated },
        ).firstOrNull()
        ?.dns

/**
 * The default network as [PrivateDnsMonitor] publishes it. Reports of the default network go through
 * [onDefault]; while that default is our VPN, changes of the physical networks underneath go through
 * [onPhysicalChange] and move only the operator's DNS, through the same [DefaultNetwork.next] path, keeping
 * the strictness the last report gave (re-review of 02762e3, Important #1).
 */
class DefaultNetworkTracker {
    @Volatile
    var value = DefaultNetwork()
        private set

    private var reported: DefaultNetwork? = null
    private var vpn: Boolean? = false

    @Synchronized
    fun onDefault(
        reported: DefaultNetwork,
        getter: DefaultNetwork?,
        vpn: Boolean?,
        underlying: DefaultNetwork?,
    ): DefaultNetwork {
        this.reported = reported
        this.vpn = vpn
        value = DefaultNetwork.next(value, reported, getter, vpn, underlying)
        return value
    }

    /** Null, changing nothing, unless the last reported default network is our VPN. */
    @Synchronized
    fun onPhysicalChange(underlying: DefaultNetwork?): DefaultNetwork? {
        val last = reported?.takeIf { vpn == true } ?: return null
        value = DefaultNetwork.next(value, last, getter = null, vpn = true, underlying = underlying)
        return value
    }
}
