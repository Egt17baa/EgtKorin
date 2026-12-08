// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.InetAddress

/** What the filter needs from the default (physical) network. */
data class DefaultNetwork(
    /** «Operador» resolvers as `ip:53`, tunnel and non-unicast addresses removed, in the network's order. */
    val operatorDns: List<String> = emptyList(),
    /** Strict private DNS (a server name is set and active): the filter does not see DNS traffic. */
    val privateDnsStrict: Boolean = false,
) {
    companion object {
        /** From the network's DNS servers and its private DNS state (`isPrivateDnsActive`, server name). */
        fun of(
            dnsServers: List<InetAddress>,
            privateDnsActive: Boolean,
            privateDnsServerName: String?,
        ): DefaultNetwork =
            DefaultNetwork(
                operatorDns = dnsServers.filter(::usable).map(VpnConfig::dnsEndpoint).distinct(),
                privateDnsStrict = privateDnsActive && !privateDnsServerName.isNullOrEmpty(),
            )

        /**
         * The value to publish for a link-properties report of the default network ([reported]). Two
         * separate decisions (CI on Android 17: the app's default network callback reports the app's own VPN,
         * whose DNS servers are the tunnel's and whose link properties carry the global private DNS state):
         * - private DNS strictness is always [reported]'s own: the setting is global and our VPN carries it;
         * - the operator's DNS servers come from a physical network ([operatorDns]).
         */
        fun next(
            previous: DefaultNetwork,
            reported: DefaultNetwork,
            getter: DefaultNetwork?,
            vpn: Boolean?,
            underlying: DefaultNetwork? = null,
        ): DefaultNetwork =
            DefaultNetwork(
                operatorDns = operatorDns(previous, reported, getter, vpn, underlying),
                privateDnsStrict = reported.privateDnsStrict,
            )

        /**
         * The operator's DNS servers after a report. [vpn] true: the reported network is our VPN (the app is
         * excluded from it, its DNS servers are the tunnel's): the DNS of the network [underlying] it, else the
         * [previous] ones. [vpn] null: the capabilities could not be read: any DNS servers found, else the
         * [previous] ones. A physical network: its own servers; if the report carries none, the ones
         * `getLinkProperties` gives for it ([getter]); none at all: empty (the Quad9 stand-in and its notice).
         */
        private fun operatorDns(
            previous: DefaultNetwork,
            reported: DefaultNetwork,
            getter: DefaultNetwork?,
            vpn: Boolean?,
            underlying: DefaultNetwork?,
        ): List<String> {
            val found = reported.operatorDns.ifEmpty { getter?.operatorDns.orEmpty() }
            return when (vpn) {
                true -> underlying?.operatorDns.orEmpty().ifEmpty { previous.operatorDns }
                null -> found.ifEmpty { previous.operatorDns }
                false -> found
            }
        }

        private fun usable(a: InetAddress): Boolean =
            !VpnConfig.isTunnelAddress(a) &&
                !a.isAnyLocalAddress &&
                !a.isLoopbackAddress &&
                !a.isLinkLocalAddress &&
                !a.isMulticastAddress
    }
}

/**
 * Follows the app's default network. The app is excluded from its own VPN ([VpnConfig.applyTo]), so this
 * is the physical network (Wi-Fi or mobile), never the tunnel. Its DNS servers feed «Operador» and its
 * private DNS state the bypass warning; every change is published in [network].
 */
class PrivateDnsMonitor(
    private val connectivity: ConnectivityManager?,
) {
    private val mutable = MutableStateFlow(DefaultNetwork())
    val network: StateFlow<DefaultNetwork> = mutable.asStateFlow()

    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            // No onLost(): losing the default network keeps the last values. Without a network no query
            // leaves the phone anyway, and the next network's link properties replace them: one filter
            // reload per network switch instead of two (one to the Quad9 stand-in, one to the new DNS).
            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) {
                contained { mutable.value = next(network, read(linkProperties)) }
            }
        }

    /** Starts listening; a failure leaves the defaults (no operator DNS, no bypass) and is logged. */
    fun start() {
        contained {
            val cm = connectivity ?: return
            cm.registerDefaultNetworkCallback(callback)
            // The same handling as a callback: the default network may already be our VPN (a quick restart).
            val network = cm.activeNetwork ?: return
            cm.getLinkProperties(network)?.let { mutable.value = next(network, read(it)) }
        }
    }

    fun stop() {
        contained { connectivity?.unregisterNetworkCallback(callback) }
    }

    private fun next(
        network: Network,
        reported: DefaultNetwork,
    ): DefaultNetwork {
        val cm = connectivity ?: return reported
        val caps = cm.getNetworkCapabilities(network)
        val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val wantGetter = vpn != true && reported.operatorDns.isEmpty()
        val getter = if (wantGetter) cm.getLinkProperties(network)?.let(::read) else null
        val underlying = if (vpn == true) underlyingOf(cm, caps) else null
        val chosen = DefaultNetwork.next(mutable.value, reported, getter, vpn, underlying)
        // Kept in the log: which network Android reported and where the operator's DNS came from (I5).
        if (vpn != false || chosen.operatorDns != reported.operatorDns) {
            Log.i(
                TAG,
                "default network: vpn=$vpn, reported DNS ${reported.operatorDns}, " +
                    "getter ${getter?.operatorDns}, underlying ${underlying?.operatorDns}, " +
                    "using ${chosen.operatorDns}, strict ${chosen.privateDnsStrict}",
            )
        }
        return chosen
    }

    /**
     * The physical network under our VPN, as far as public APIs tell: `getUnderlyingNetworks` is hidden from
     * apps, but the VPN's capabilities carry the transports of the network it runs on (CI, API 37: `WIFI|VPN`
     * over the Wi-Fi network). So: a non-VPN network with internet that shares one of those transports,
     * validated ones first, with usable DNS servers. Null if none (the previous DNS then stays).
     */
    @Suppress("DEPRECATION") // allNetworks: the only public list of every network the app can see
    private fun underlyingOf(
        cm: ConnectivityManager,
        vpnCaps: NetworkCapabilities?,
    ): DefaultNetwork? {
        val transports = PHYSICAL_TRANSPORTS.filter { vpnCaps?.hasTransport(it) == true }
        val candidates =
            cm.allNetworks.mapNotNull { n ->
                val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
                val physical =
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        transports.any { caps.hasTransport(it) }
                if (physical) n to caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) else null
            }
        return candidates
            .sortedByDescending { it.second }
            .mapNotNull { (n, _) -> cm.getLinkProperties(n) }
            .map(::read)
            .firstOrNull { it.operatorDns.isNotEmpty() }
    }

    private fun read(lp: LinkProperties): DefaultNetwork =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            DefaultNetwork.of(lp.dnsServers, lp.isPrivateDnsActive, lp.privateDnsServerName)
        } else {
            DefaultNetwork.of(lp.dnsServers, privateDnsActive = false, privateDnsServerName = null)
        }

    // A bug or a platform quirk here must never take the VPN service down with it.
    @Suppress("TooGenericExceptionCaught")
    private inline fun contained(block: () -> Unit) {
        try {
            block()
        } catch (e: RuntimeException) {
            Log.w(TAG, "default network monitor", e)
        }
    }

    private companion object {
        const val TAG = "EgtKorin"
        val PHYSICAL_TRANSPORTS =
            listOf(
                NetworkCapabilities.TRANSPORT_WIFI,
                NetworkCapabilities.TRANSPORT_CELLULAR,
                NetworkCapabilities.TRANSPORT_ETHERNET,
                NetworkCapabilities.TRANSPORT_BLUETOOTH,
            )
    }
}
