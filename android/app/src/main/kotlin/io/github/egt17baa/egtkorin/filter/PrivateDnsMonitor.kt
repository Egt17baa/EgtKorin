// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.flow.StateFlow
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
 * should be the physical network (Wi-Fi or mobile); on Android 17 it is our VPN itself, whose link
 * properties may not change when the network underneath does, so the physical networks are watched too.
 * Their DNS servers feed «Operador» and the default network's private DNS state the bypass warning; every
 * change is published in [network], which is [tracker]'s own: only the tracker sets it (follow-up 3, Minor A).
 */
class PrivateDnsMonitor(
    private val connectivity: ConnectivityManager?,
    private val tracker: DefaultNetworkTracker = DefaultNetworkTracker(),
) {
    val network: StateFlow<DefaultNetwork> = tracker.network

    @Volatile
    private var lastDefault: Network? = null

    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) {
                contained { onDefault(network, read(linkProperties)) }
            }

            // Our VPN's transports follow the network it runs on (Wi-Fi to cellular).
            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                contained { onPhysicalChange() }
            }

            // No network at all: the strict private DNS warning goes, the operator's DNS stays (M11).
            override fun onLost(network: Network) {
                contained { onDefaultLost() }
            }
        }

    /** Any change of a physical network: only acted on while the default network is our VPN. */
    private val physicalCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                contained { onPhysicalChange() }
            }

            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) {
                contained { onPhysicalChange() }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                contained { onPhysicalChange() }
            }

            override fun onLost(network: Network) {
                contained { onPhysicalChange() }
            }
        }

    /**
     * Starts listening, in three steps, each contained on its own so that one failing does not skip the next
     * (follow-up 3, Minor B): the default network callback, the physical networks callback, the initial read.
     * A failure is logged; with all three failed the defaults stay (no operator DNS, no bypass).
     */
    fun start() {
        val cm = connectivity ?: return
        contained { cm.registerDefaultNetworkCallback(callback) }
        contained {
            val physical =
                NetworkRequest
                    .Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
            cm.registerNetworkCallback(physical, physicalCallback)
        }
        contained {
            // The same handling as a callback: the default network may already be our VPN (a quick restart).
            val network = cm.activeNetwork ?: return@contained
            cm.getLinkProperties(network)?.let { onDefault(network, read(it)) }
        }
    }

    fun stop() {
        contained { connectivity?.unregisterNetworkCallback(callback) }
        contained { connectivity?.unregisterNetworkCallback(physicalCallback) }
    }

    private fun onDefault(
        network: Network,
        reported: DefaultNetwork,
    ) {
        val cm = connectivity ?: return
        lastDefault = network
        val caps = cm.getNetworkCapabilities(network)
        val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val wantGetter = vpn != true && reported.operatorDns.isEmpty()
        val getter = if (wantGetter) cm.getLinkProperties(network)?.let(::read) else null
        val underlying = if (vpn == true) underlyingOf(cm, caps) else null
        val chosen = tracker.onDefault(reported, getter, vpn, underlying)
        // Kept in the log: which network Android reported and where the operator's DNS came from (I5).
        if (vpn != false || chosen.operatorDns != reported.operatorDns) {
            Log.i(
                TAG,
                "default network: vpn=$vpn, reported DNS ${reported.operatorDns}, " +
                    "getter ${getter?.operatorDns}, underlying ${underlying?.operatorDns}, " +
                    "using ${chosen.operatorDns}, strict ${chosen.privateDnsStrict}",
            )
        }
    }

    private fun onDefaultLost() {
        val before = tracker.value
        val chosen = tracker.onDefaultLost()
        if (chosen != before) Log.i(TAG, "default network lost: strict private DNS warning cleared")
    }

    /** The walk of every network ([underlyingOf]) runs only while the default network is our VPN (Minor C). */
    private fun onPhysicalChange() {
        val cm = connectivity ?: return
        val before = tracker.value
        val chosen =
            tracker.onPhysicalChange {
                underlyingOf(cm, lastDefault?.let(cm::getNetworkCapabilities))
            } ?: return
        if (chosen != before) Log.i(TAG, "physical network under our VPN: using ${chosen.operatorDns}")
    }

    /**
     * The physical network under our VPN, as far as public APIs tell ([underlyingAmong]):
     * `getUnderlyingNetworks` is hidden from apps, but the VPN's capabilities carry the transports of the
     * network it runs on (CI, API 37: `WIFI|VPN` over the Wi-Fi network). Null if none (the previous DNS
     * then stays).
     */
    @Suppress("DEPRECATION") // allNetworks: the only public list of every network the app can see
    private fun underlyingOf(
        cm: ConnectivityManager,
        vpnCaps: NetworkCapabilities?,
    ): DefaultNetwork? {
        val vpnTransports = PHYSICAL_TRANSPORTS.filter { vpnCaps?.hasTransport(it) == true }.toSet()
        val candidates =
            cm.allNetworks.mapNotNull { n ->
                val caps = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
                NetworkCandidate(
                    transports = PHYSICAL_TRANSPORTS.filter(caps::hasTransport).toSet(),
                    vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                    internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                    validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    dns = cm.getLinkProperties(n)?.let(::read),
                )
            }
        return underlyingAmong(vpnTransports, candidates)
    }

    private fun read(lp: LinkProperties): DefaultNetwork =
        DefaultNetwork.of(
            dnsServers = lp.dnsServers,
            privateDnsActive = lp.isPrivateDnsActive,
            privateDnsServerName = lp.privateDnsServerName,
        )

    // A bug or a platform quirk here must never take the VPN service down with it.
    @Suppress("TooGenericExceptionCaught")
    private inline fun contained(block: () -> Unit) {
        try {
            block()
        } catch (e: RuntimeException) {
            safeLog("default network monitor", e)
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
