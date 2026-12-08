// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Process

/**
 * Tells when Android has brought up this app's VPN network (TRANSPORT_VPN): from then on the other apps'
 * DNS goes through the tunnel. The filter is not shown as Active before that (final review M3); the
 * runner caps the wait at 2 s, so a device that never reports it only delays the status. From Android 11
 * (API 30, where `NetworkCapabilities.getOwnerUid` exists) a VPN network whose owner is known must be this
 * app's ([ownUid]); before, there is no owner to read, and the only VPN of this user that can be up while
 * the tunnel is open is this one (Android runs one VPN per user; a second one revokes ours). [onReady] runs
 * on a binder thread and must only post work.
 */
class VpnNetworkWatch(
    private val connectivity: ConnectivityManager?,
    private val ownUid: Int,
    private val onReady: () -> Unit,
) {
    @Volatile
    var ready = false
        private set

    private val vpns = mutableSetOf<Network>()

    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(
                network: Network,
                caps: NetworkCapabilities,
            ) {
                if (!isOurs(caps)) return
                val first =
                    synchronized(vpns) {
                        vpns.add(network)
                        val before = ready
                        ready = true
                        !before
                    }
                if (first) survive("vpn network callback") { onReady() }
            }

            override fun onLost(network: Network) {
                synchronized(vpns) {
                    vpns.remove(network)
                    ready = vpns.isNotEmpty()
                }
            }
        }

    private fun isOurs(caps: NetworkCapabilities): Boolean =
        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || ownedByUs(caps.ownerUid))

    private fun ownedByUs(owner: Int): Boolean = owner == Process.INVALID_UID || owner == ownUid

    /** Starts listening; a failure is logged and leaves [ready] false (the runner's 2 s cap applies). */
    fun start() {
        survive("vpn network watch") {
            val request =
                NetworkRequest
                    .Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    // A DNS-only VPN has no default route: it need not offer INTERNET to count.
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
            connectivity?.registerNetworkCallback(request, callback)
        }
    }

    fun stop() {
        survive("vpn network watch stop") { connectivity?.unregisterNetworkCallback(callback) }
    }
}
