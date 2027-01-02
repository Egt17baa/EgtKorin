// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import io.github.egt17baa.egtkorin.safeLog

/**
 * The networks an update may use. With the filter on, the phone's own, never a VPN: Android 17 reports the app's VPN as
 * the app's own default network, though the app is outside it, so what Android says of that one (valid, metered) does
 * not tell whether the lists can be downloaded. With the filter off, a VPN is another app's, and nothing goes round it.
 */
class UpdateNetworks(
    private val connectivity: ConnectivityManager?,
) {
    constructor(context: Context) : this(context.getSystemService(ConnectivityManager::class.java))

    /** False only when Android says there is none: if it cannot be read, the attempt itself tells. */
    fun connected(): Boolean = physical()?.isNotEmpty() ?: true

    /**
     * An unmetered one (Wi-Fi), a validated one first; null if there is none or it cannot be read. With the filter off,
     * only the one Android gives the app, which is another app's VPN while there is one.
     */
    fun unmetered(filterOn: Boolean): Network? =
        (if (filterOn) physical() else given())
            .orEmpty()
            .filter { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) }
            .maxByOrNull { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }
            ?.first

    /**
     * False when Android says that [network] does not reach the internet, as behind the sign-in page of a hotel; for
     * none in particular, that no network of the phone does.
     */
    fun validated(network: Network?): Boolean {
        val asked = if (network == null) physical() else read { listOf(network) }
        return asked?.any { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) } ?: true
    }

    @Suppress("DEPRECATION") // allNetworks: the only public list of every network the app can see
    private fun physical(): List<Pair<Network, NetworkCapabilities>>? =
        read { it.allNetworks.asList() }
            ?.filterNot { (_, caps) -> caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) }

    /** The app's default network. */
    private fun given() = read { listOfNotNull(it.activeNetwork) }

    /** Those of [which] with internet, and what Android says of each; null if it cannot be read. */
    private fun read(which: (ConnectivityManager) -> List<Network>): List<Pair<Network, NetworkCapabilities>>? =
        try {
            connectivity?.let { cm ->
                which(cm)
                    .mapNotNull { n -> cm.getNetworkCapabilities(n)?.let { n to it } }
                    .filter { (_, caps) -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) }
            }
        } catch (e: SecurityException) {
            safeLog("networks unreadable", e)
            null
        }
}
