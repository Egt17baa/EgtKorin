// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import io.github.egt17baa.egtkorin.safeLog

/**
 * Whether a VPN that is not this app's is connected. `VpnService.prepare` is no mere question: with the consent still
 * given, it disconnects the other app's VPN and answers «yes». So only the switch, tapped by the person, may call it
 * without asking here first. A VPN that is still connecting has no network yet and is not seen.
 */
internal class OtherVpn(
    private val connectivity: ConnectivityManager?,
    private val ownUid: Int,
) {
    /** Null when it cannot be known. Android hides whose a VPN is: one not known to be ours is another's. */
    @Suppress("DEPRECATION", "TooGenericExceptionCaught") // allNetworks: the only list of them; any failure: unknown
    fun connected(): Boolean? =
        try {
            // No capabilities: that network is gone.
            connectivity?.allNetworks?.mapNotNull(connectivity::getNetworkCapabilities)?.any {
                it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && it.ownerUid != ownUid
            }
        } catch (e: RuntimeException) {
            safeLog("networks unreadable: no VPN of ours is asked for", e)
            null
        }
}
