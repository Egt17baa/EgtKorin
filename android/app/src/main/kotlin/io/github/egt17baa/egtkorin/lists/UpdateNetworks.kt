// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import io.github.egt17baa.egtkorin.safeLog

/**
 * The networks an update may use: the phone's own, never a VPN. With the filter on, Android 17 reports the app's VPN
 * as the app's own default network, though the app is outside it, so what Android says of that one (valid, metered)
 * does not tell whether the lists can be downloaded.
 */
class UpdateNetworks(
    private val connectivity: ConnectivityManager?,
) {
    constructor(context: Context) : this(context.getSystemService(ConnectivityManager::class.java))

    /** False only when Android says there is none: if it cannot be read, the attempt itself tells. */
    fun connected(): Boolean = read()?.isNotEmpty() ?: true

    /** An unmetered one (Wi-Fi), a validated one first; null if there is none or it cannot be read. */
    fun unmetered(): Network? =
        read()
            .orEmpty()
            .filter { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) }
            .maxByOrNull { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }
            ?.first

    @Suppress("DEPRECATION") // allNetworks: the only public list of every network the app can see
    private fun read(): List<Pair<Network, NetworkCapabilities>>? =
        try {
            connectivity?.let { cm ->
                cm.allNetworks.mapNotNull { n -> cm.getNetworkCapabilities(n)?.let { n to it } }.filter { (_, caps) ->
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                }
            }
        } catch (e: SecurityException) {
            safeLog("networks unreadable", e)
            null
        }
}
