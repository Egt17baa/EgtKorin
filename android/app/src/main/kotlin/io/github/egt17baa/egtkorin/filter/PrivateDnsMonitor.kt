// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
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
                contained { mutable.value = read(linkProperties) }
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
