// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Process

/**
 * Tells when Android has brought up this app's VPN network (TRANSPORT_VPN): from then on the other apps'
 * DNS goes through the tunnel. The filter is not shown as Active before that (final review M3); a start the runner
 * cannot confirm within `FilterRunner.VPN_CONFIRM_MS` counts as failed (general audit A-M1). A VPN network whose
 * owner is known (`NetworkCapabilities.getOwnerUid`) must be this app's ([ownUid]); one whose owner is not reported
 * is accepted, since the only VPN of this user that can be up while the tunnel is open is this one (Android runs one
 * VPN per user; a second one revokes ours). [onReady], and [onLost] when the last such network is lost, run on a
 * binder thread and must only post work.
 */
class VpnNetworkWatch(
    private val connectivity: ConnectivityManager?,
    private val ownUid: Int,
    private val onReady: () -> Unit,
    private val onLost: () -> Unit = {},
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
                val gone =
                    synchronized(vpns) {
                        vpns.remove(network)
                        val before = ready
                        ready = vpns.isNotEmpty()
                        before && !ready
                    }
                // The runner lowers the published state (general audit A-M2): Active must not outlive the network.
                if (gone) survive("vpn network callback") { onLost() }
            }
        }

    private fun isOurs(caps: NetworkCapabilities): Boolean =
        caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && ownedByUs(caps.ownerUid)

    private fun ownedByUs(owner: Int): Boolean = owner == Process.INVALID_UID || owner == ownUid

    /** Starts listening; a failure is logged and leaves [ready] false (the runner's confirmation bound applies). */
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
