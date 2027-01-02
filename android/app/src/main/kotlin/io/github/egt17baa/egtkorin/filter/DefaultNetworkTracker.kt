// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** A network the app can see, as far as choosing the one under our VPN goes. */
data class NetworkCandidate(
    /** Its physical transports (`NetworkCapabilities.TRANSPORT_*`). */
    val transports: Set<Int>,
    val vpn: Boolean,
    val internet: Boolean,
    val validated: Boolean,
    /** Its DNS servers as [DefaultNetwork.of] reads them; null if its link properties could not be read. */
    val dns: DefaultNetwork?,
)

/**
 * The DNS of the physical network under our VPN: among the non-VPN networks with Internet and DNS servers,
 * those sharing a transport with the VPN first, validated ones first within each group. With no shared
 * transport any of them will do, better than publishing nothing (re-review of 02762e3, Minor 1).
 */
fun underlyingAmong(
    vpnTransports: Set<Int>,
    candidates: List<NetworkCandidate>,
): DefaultNetwork? =
    candidates
        .filter { !it.vpn && it.internet && it.dns?.operatorDns?.isNotEmpty() == true }
        .sortedWith(
            compareByDescending<NetworkCandidate> { c -> c.transports.any { it in vpnTransports } }
                .thenByDescending { it.validated },
        ).firstOrNull()
        ?.dns

/**
 * The default network as [PrivateDnsMonitor] publishes it. Reports of the default network go through
 * [onDefault]; while that default is our VPN, changes of the physical networks underneath go through
 * [onPhysicalChange] and move only the operator's DNS, through the same [DefaultNetwork.next] path, keeping
 * the strictness the last report gave (re-review of 02762e3, Important #1).
 *
 * The tracker is the only owner of the published value: [network] is set inside the synchronized methods, so
 * it always follows the order in which they computed it, whatever thread called them (follow-up 3, Minor A).
 */
class DefaultNetworkTracker {
    private val published = MutableStateFlow(DefaultNetwork())

    /** Every value computed by [onDefault] and [onPhysicalChange], in the order they were computed. */
    val network: StateFlow<DefaultNetwork> = published.asStateFlow()

    /** The last value computed (the current value of [network]). */
    val value: DefaultNetwork get() = published.value

    private var reported: DefaultNetwork? = null

    /** What the default network said last of its private DNS. */
    private var own = StrictPrivateDns.NO

    /** Whether a private DNS server is set on the phone ([PrivateDnsServer]), whatever the default network says. */
    private var onPhone = StrictPrivateDns.NO
    private var vpn: Boolean? = false

    /** How many reports of the default network came so far; one more read is only worth what none came after. */
    @Volatile
    var reports = 0L
        private set

    @Synchronized
    fun onDefault(
        reported: DefaultNetwork,
        getter: DefaultNetwork?,
        vpn: Boolean?,
        underlying: DefaultNetwork?,
    ): DefaultNetwork {
        reports++
        this.reported = reported
        this.vpn = vpn
        own = reported.privateDnsStrict
        return publish(DefaultNetwork.next(published.value, reported, getter, vpn, underlying))
    }

    /**
     * Whether private DNS is strict on the network reported now, set before the rest of its report ([onDefault]) is
     * read, so that a failure there leaves nothing of the network before. The DNS servers stay.
     */
    @Synchronized
    fun onPrivateDns(strict: StrictPrivateDns) {
        reports++
        own = strict
        publish(published.value)
    }

    /** Whether a private DNS server is set on the phone, when it is looked at again. */
    @Synchronized
    fun onPhonePrivateDns(set: StrictPrivateDns) {
        onPhone = set
        publish(published.value)
    }

    /** Yes if either says so; else not known if the phone's own is not, whatever the network says. */
    private fun publish(network: DefaultNetwork): DefaultNetwork {
        val strict =
            when {
                onPhone == StrictPrivateDns.YES || own == StrictPrivateDns.YES -> StrictPrivateDns.YES
                onPhone == StrictPrivateDns.UNKNOWN -> StrictPrivateDns.UNKNOWN
                else -> own
            }
        published.value = network.copy(privateDnsStrict = strict)
        return published.value
    }

    /**
     * As [onPrivateDns], for a read that nobody reported, begun when there were [reportsBefore] ([reports]): a report
     * that came since is newer, and stays.
     */
    @Synchronized
    fun onPrivateDnsRead(
        strict: StrictPrivateDns,
        reportsBefore: Long,
    ) {
        if (reports == reportsBefore) onPrivateDns(strict)
    }

    /**
     * The default network was lost and none replaced it yet: the strict private DNS warning goes (there is no network
     * whose DNS Android could send elsewhere, spec 5b §6 M11), the operator's DNS servers stay. Without a network no
     * query leaves the phone, and the next network's report replaces them: one filter reload per switch, not two
     * (one to the Quad9 stand-in, one to the new DNS).
     */
    @Synchronized
    fun onDefaultLost(): DefaultNetwork {
        reports++
        own = StrictPrivateDns.NO
        return publish(published.value)
    }

    /**
     * Null, changing nothing, unless the last reported default network is our VPN. Only then is [underlying]
     * called (it walks every network, follow-up 3, Minor C), under this tracker's lock: it must not call the
     * tracker. Callbacks are already serial on the connectivity thread.
     */
    @Synchronized
    fun onPhysicalChange(underlying: () -> DefaultNetwork?): DefaultNetwork? {
        val last = reported?.takeIf { vpn == true } ?: return null
        val dns = underlying()
        return publish(DefaultNetwork.next(published.value, last, getter = null, vpn = true, underlying = dns))
    }
}
