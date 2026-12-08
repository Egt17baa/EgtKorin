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
         * The value to publish after a link-properties [callback] for the default network. A VPN network is
         * ignored ([previous] stays): the app is excluded from its own VPN, so its tunnel addresses are never
         * the operator's DNS. If the callback's link properties carry no usable DNS but [getter]
         * (`getLinkProperties` of the same network) does, the getter's view wins: on Android 17 the app read
         * the network's DNS with the getter while «Operador» had fallen back to Quad9 (final review I5).
         */
        fun next(
            previous: DefaultNetwork,
            callback: DefaultNetwork,
            getter: DefaultNetwork?,
            vpn: Boolean,
        ): DefaultNetwork =
            when {
                vpn -> previous
                callback.operatorDns.isEmpty() && getter != null && getter.operatorDns.isNotEmpty() -> getter
                else -> callback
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
            cm.getLinkProperties(cm.activeNetwork)?.let { mutable.value = read(it) }
        }
    }

    fun stop() {
        contained { connectivity?.unregisterNetworkCallback(callback) }
    }

    private fun next(
        network: Network,
        fromCallback: DefaultNetwork,
    ): DefaultNetwork {
        val cm = connectivity ?: return fromCallback
        val vpn = cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val fromGetter = if (fromCallback.operatorDns.isEmpty()) cm.getLinkProperties(network)?.let(::read) else null
        val chosen = DefaultNetwork.next(mutable.value, fromCallback, fromGetter, vpn)
        // Kept in the log: which of the two views Android filled in is what the I5 check on Android 17 tells.
        if (vpn || chosen !== fromCallback) {
            Log.i(
                TAG,
                "default network callback: vpn=$vpn, callback DNS ${fromCallback.operatorDns}, " +
                    "getter DNS ${fromGetter?.operatorDns}, using ${chosen.operatorDns}",
            )
        }
        return chosen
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
    }
}
