// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.SystemClock
import android.util.Log
import io.github.egt17baa.egtkorin.BuildConfig
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.flow.StateFlow
import java.net.InetAddress

/**
 * Whether private DNS is strict (a server name is set): Android then sends the DNS past the filter, or nowhere if that
 * server cannot be reached.
 */
enum class StrictPrivateDns {
    NO,
    YES,

    /** It could not be read: never taken for [NO]. */
    UNKNOWN,
    ;

    companion object {
        /**
         * From the network's private DNS server name. Android gives one in strict mode only, so the name alone is a
         * yes: `isPrivateDnsActive` may say that it is not in use.
         */
        fun of(serverName: String?): StrictPrivateDns = if (serverName.isNullOrEmpty()) NO else YES
    }
}

/** What the filter needs from the default (physical) network. */
data class DefaultNetwork(
    /** «Operador» resolvers as `ip:53`, tunnel and non-unicast addresses removed, in the network's order. */
    val operatorDns: List<String> = emptyList(),
    /** Strict private DNS: the filter does not see DNS traffic. [StrictPrivateDns.NO] while there is no network. */
    val privateDnsStrict: StrictPrivateDns = StrictPrivateDns.NO,
) {
    companion object {
        /** From the network's DNS servers and what is known of its private DNS. */
        fun of(
            dnsServers: List<InetAddress>,
            privateDnsStrict: StrictPrivateDns,
        ): DefaultNetwork =
            DefaultNetwork(
                operatorDns = dnsServers.filter(::usable).map(VpnConfig::dnsEndpoint).distinct(),
                privateDnsStrict = privateDnsStrict,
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
@Suppress("TooManyFunctions") // One function per report and per read, each contained on its own.
class PrivateDnsMonitor(
    private val connectivity: ConnectivityManager?,
    private val tracker: DefaultNetworkTracker = DefaultNetworkTracker(),
    /** A debug build: its log says which DNS servers the network has; any other says only how many. */
    private val debug: Boolean = BuildConfig.DEBUG,
    private val elapsedMs: () -> Long = SystemClock::elapsedRealtime,
    /** The phone's own setting, besides what its default network says. */
    private val server: PrivateDnsServer = PrivateDnsServer(connectivity) { null },
) {
    val network: StateFlow<DefaultNetwork> = tracker.network

    @Volatile
    private var lastDefault: Network? = null

    /** Android accepted the default network callback: a change of its private DNS will be reported. */
    @Volatile
    private var followed = false

    /** Between [start] and [stop]. */
    @Volatile
    private var running = false

    /** A network carried the name of a private DNS server when they were last looked at ([lookForServer]). */
    @Volatile
    private var serverOnNetwork = false

    /** When (by [elapsedMs]) private DNS was last read with no report ([start], [readAgain]). */
    private var readAtMs = 0L

    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) {
                onReport(network, linkProperties)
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
                contained { lookForServer() }
                contained { onPhysicalChange() }
            }

            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) {
                contained { lookForServer() }
                contained { onPhysicalChange() }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                contained { onPhysicalChange() }
            }

            override fun onLost(network: Network) {
                contained { lookForServer() }
                contained { onPhysicalChange() }
            }
        }

    /**
     * Starts listening, in three steps, each contained on its own so that one failing does not skip the next
     * (follow-up 3, Minor B): the default network callback, the physical networks callback, the initial read.
     * A failure is logged; with all three failed there is no operator DNS, and whether private DNS is strict is not
     * known.
     */
    fun start() {
        lookForServer()
        val cm = connectivity ?: return tracker.onPrivateDns(StrictPrivateDns.UNKNOWN)
        running = true
        readAtMs = elapsedMs()
        follow(cm)
        contained {
            val physical =
                NetworkRequest
                    .Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build()
            cm.registerNetworkCallback(physical, physicalCallback)
        }
        // The same handling as a callback: the default network may already be our VPN (a quick restart).
        var active: Network? = null
        var properties: LinkProperties? = null
        var none = false
        contained {
            active = cm.activeNetwork
            none = active == null
            properties = active?.let(cm::getLinkProperties)
        }
        // No network: no bypass, until one is reported; not known if none would be.
        if (!none || !followed) onReport(active, properties)
    }

    /** Asks for the default network's reports ([followed]). */
    private fun follow(cm: ConnectivityManager) {
        // Set before the call: the first report may come before it returns.
        followed = true
        var accepted = false
        contained {
            cm.registerDefaultNetworkCallback(callback)
            accepted = true
        }
        followed = accepted
    }

    /**
     * While private DNS is not known, one more read each [READ_AGAIN_MS] at most (the service's tick calls this while
     * the phone is awake): Android may report nothing more of a network until it is left. Reports that were refused at
     * [start] are asked for again first. Nothing is read of the network while it is known; the phone's own setting,
     * each time: nobody reports its change.
     */
    fun readAgain() {
        if (running) tracker.onPhonePrivateDns(onPhone())
        val now = elapsedMs()
        val due = running && now - readAtMs >= READ_AGAIN_MS
        if (tracker.value.privateDnsStrict != StrictPrivateDns.UNKNOWN || !due) return
        val cm = connectivity ?: return
        readAtMs = now
        if (!followed) follow(cm)
        // Stopped meanwhile, on another thread: nothing stays registered.
        if (!running) stop()
        val before = tracker.reports
        contained {
            // None given: there is no network, or it is blocked for this app. A loss is reported ([callback]).
            val active = cm.activeNetwork ?: return@contained
            tracker.onPrivateDnsRead(ifFollowed(strictOf(cm.getLinkProperties(active))), before)
        }
    }

    fun stop() {
        running = false
        contained { connectivity?.unregisterNetworkCallback(callback) }
        contained { connectivity?.unregisterNetworkCallback(physicalCallback) }
    }

    /**
     * A report of the default network. Whether private DNS is strict is read first and on its own: neither its failure
     * nor that of the rest leaves the state of the network before in its place. Unreadable: not known.
     */
    private fun onReport(
        network: Network?,
        properties: LinkProperties?,
    ) {
        lookForServer()
        val strict = ifFollowed(strictOf(properties))
        tracker.onPrivateDns(strict)
        if (network != null && properties != null) {
            contained { onDefault(network, DefaultNetwork.of(properties.dnsServers, strict)) }
        }
    }

    /** Whether private DNS is strict in [properties]; not known when it cannot be read. */
    private fun strictOf(properties: LinkProperties?): StrictPrivateDns {
        var strict = StrictPrivateDns.UNKNOWN
        contained {
            properties?.let { strict = StrictPrivateDns.of(it.privateDnsServerName) }
        }
        return strict
    }

    /** [strict], but a «no» read once and never followed is not known: a change would not be heard. */
    private fun ifFollowed(strict: StrictPrivateDns): StrictPrivateDns =
        if (strict == StrictPrivateDns.NO && !followed) StrictPrivateDns.UNKNOWN else strict

    private fun onDefault(
        network: Network,
        reported: DefaultNetwork,
    ) {
        val cm = connectivity ?: return
        lastDefault = network
        val caps = cm.getNetworkCapabilities(network)
        val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val wantGetter = vpn != true && reported.operatorDns.isEmpty()
        val getter = if (wantGetter) cm.getLinkProperties(network)?.let(::dnsOf) else null
        val underlying = if (vpn == true) underlyingOf(cm, caps) else null
        val chosen = tracker.onDefault(reported, getter, vpn, underlying)
        // Kept in the log: which network Android reported and where the operator's DNS came from (I5).
        if (vpn != false || chosen.operatorDns != reported.operatorDns) {
            Log.i(
                TAG,
                "default network: vpn=$vpn, reported DNS ${logged(reported.operatorDns)}, " +
                    "getter ${logged(getter?.operatorDns)}, underlying ${logged(underlying?.operatorDns)}, " +
                    "using ${logged(chosen.operatorDns)}, strict ${chosen.privateDnsStrict}",
            )
        }
    }

    /** Before anything else of a report is published: a server that is set is never «no» for a moment. */
    private fun lookForServer() {
        serverOnNetwork = server.onANetwork()
        tracker.onPhonePrivateDns(onPhone())
    }

    /** Whether a private DNS server is set: the setting is read now, the networks were by [lookForServer]. */
    private fun onPhone(): StrictPrivateDns = if (serverOnNetwork) StrictPrivateDns.YES else server.inSettings()

    private fun onDefaultLost() {
        lookForServer()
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
        if (chosen != before) Log.i(TAG, "physical network under our VPN: using ${logged(chosen.operatorDns)}")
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
                    dns = cm.getLinkProperties(n)?.let(::dnsOf),
                )
            }
        return underlyingAmong(vpnTransports, candidates)
    }

    /** The servers only: private DNS is the report's own ([onReport]). */
    private fun dnsOf(lp: LinkProperties) = DefaultNetwork.of(lp.dnsServers, StrictPrivateDns.UNKNOWN)

    /** What the log says of [servers]: which ones only in a debug build, since they say where the phone is. */
    private fun logged(servers: List<String>?): String = (if (debug) servers else servers?.size).toString()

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

        /** The least time between two reads that nobody reported ([readAgain]). */
        const val READ_AGAIN_MS = 60_000L
        val PHYSICAL_TRANSPORTS =
            listOf(
                NetworkCapabilities.TRANSPORT_WIFI,
                NetworkCapabilities.TRANSPORT_CELLULAR,
                NetworkCapabilities.TRANSPORT_ETHERNET,
                NetworkCapabilities.TRANSPORT_BLUETOOTH,
            )
    }
}
