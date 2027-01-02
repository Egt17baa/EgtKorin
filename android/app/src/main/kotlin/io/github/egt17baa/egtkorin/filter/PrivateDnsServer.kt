// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.ContentResolver
import android.net.ConnectivityManager
import android.provider.Settings
import io.github.egt17baa.egtkorin.safeLog

/**
 * Whether the person set a private DNS server on the phone (strict mode): Android then asks that server and not the
 * filter, and if it cannot be reached the apps are left without names. Two sources, and either is enough: the phone's
 * own setting, and the server's name on any of its networks. What the default network says ([PrivateDnsMonitor]) was
 * not: a phone that always had one set said nothing of it. A source that cannot be read adds nothing; neither is ever a
 * «no».
 */
class PrivateDnsServer(
    private val connectivity: ConnectivityManager?,
    /** `private_dns_mode` of the phone; null: never set. */
    private val mode: () -> String?,
) {
    constructor(connectivity: ConnectivityManager?, resolver: ContentResolver) :
        this(connectivity, { Settings.Global.getString(resolver, MODE) })

    /** Said once: the setting is read each second while the filter is on. */
    @Volatile
    private var said = false

    fun isSet(): Boolean = inSettings() || onANetwork()

    /** Cheap: Android keeps the value in this process and tells when it changes. */
    fun inSettings(): Boolean = contained { mode() == STRICT }

    @Suppress("DEPRECATION") // allNetworks: the only public list of every network the app can see
    fun onANetwork(): Boolean =
        contained {
            connectivity?.allNetworks.orEmpty().any { n ->
                val name = connectivity?.getLinkProperties(n)?.privateDnsServerName
                StrictPrivateDns.of(name) == StrictPrivateDns.YES
            }
        }

    @Suppress("TooGenericExceptionCaught") // A platform quirk here never takes the filter or the screen down.
    private inline fun contained(read: () -> Boolean): Boolean =
        try {
            read()
        } catch (e: RuntimeException) {
            if (!said) safeLog("private DNS setting unreadable", e)
            said = true
            false
        }

    private companion object {
        /** `Settings.Global.PRIVATE_DNS_MODE` and its strict value: hidden in the SDK, readable by apps. */
        const val MODE = "private_dns_mode"
        const val STRICT = "hostname"
    }
}
