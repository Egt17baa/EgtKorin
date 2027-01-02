// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.provider.Settings
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.annotation.Resetter
import org.robolectric.shadow.api.Shadow
import org.robolectric.shadows.ShadowConnectivityManager
import org.robolectric.shadows.ShadowLog
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities
import java.net.InetAddress

/** The wiring of [PrivateDnsMonitor] around [DefaultNetworkTracker] (follow-up 3 re-review, Minors A and B). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PrivateDnsMonitorTest {
    private lateinit var cm: ConnectivityManager

    /** The active network is a Wi-Fi network with Internet whose DNS server is `192.0.2.53`. */
    @Before
    fun setUp() {
        val context = RuntimeEnvironment.getApplication() as Context
        cm = context.getSystemService(ConnectivityManager::class.java)
        val network = checkNotNull(cm.activeNetwork)
        val caps =
            ShadowNetworkCapabilities.newInstance().also {
                shadowOf(it).addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            }
        shadowOf(cm).setNetworkCapabilities(network, caps)
        // addDnsServer is hidden from apps; Robolectric runs the platform's own class, which has it.
        val lp = LinkProperties()
        LinkProperties::class.java
            .getMethod("addDnsServer", InetAddress::class.java)
            .invoke(lp, InetAddress.getByName("192.0.2.53"))
        shadowOf(cm).setLinkProperties(network, lp)
    }

    @After
    fun readable() {
        FlakyLinkProperties.reset()
        LateDefaultRegistration.accept()
    }

    @Test
    @Config(shadows = [FailingPhysicalRegistration::class])
    fun `initial_read_runs_even_if_physical_registration_fails - each start step is contained on its own (B)`() {
        val monitor = PrivateDnsMonitor(cm)

        monitor.start()

        assertEquals(listOf("192.0.2.53:53"), monitor.network.value.operatorDns)
    }

    @Test
    @Config(shadows = [FailingDefaultRegistration::class])
    fun `physical_registration_runs_even_if_default_registration_fails - and so does the initial read (B)`() {
        val monitor = PrivateDnsMonitor(cm)

        monitor.start()

        assertEquals("the physical networks callback", 1, shadowOf(cm).networkCallbacks.size)
        assertEquals(listOf("192.0.2.53:53"), monitor.network.value.operatorDns)
    }

    @Test
    fun `monitor_publishes_the_trackers_value - the tracker is the only owner of what is published (A)`() {
        val tracker = DefaultNetworkTracker()
        val monitor = PrivateDnsMonitor(cm, tracker)
        monitor.start()
        assertEquals(listOf("192.0.2.53:53"), monitor.network.value.operatorDns)

        val moved = DefaultNetwork(listOf("198.51.100.1:53"))
        tracker.onDefault(moved, getter = null, vpn = false, underlying = null)

        assertEquals(moved, monitor.network.value)
    }

    // Spec 5b §6 M11: the strict private DNS warning used to stay after the default network was lost, so the
    // screen said that Android sends DNS elsewhere while there was no network at all.
    @Test
    fun `strict_private_dns_warning_cleared_when_default_network_lost - the operator's DNS stays`() {
        val tracker = DefaultNetworkTracker()
        val monitor = PrivateDnsMonitor(cm, tracker)
        monitor.start()
        val strict = DefaultNetwork(listOf("192.0.2.53:53"), privateDnsStrict = StrictPrivateDns.YES)
        tracker.onDefault(strict, getter = null, vpn = false, underlying = null)
        assertEquals(StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)

        val network = checkNotNull(cm.activeNetwork)
        shadowOf(cm).networkCallbacks.forEach { it.onLost(network) }

        assertEquals("no network, no bypass", StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
        val dns = monitor.network.value.operatorDns
        assertEquals("one reload per network switch, as before", listOf("192.0.2.53:53"), dns)
    }

    /** Hands [properties] to the monitor's callbacks as a report of the active network. */
    private fun report(properties: LinkProperties = LinkProperties()) {
        val network = checkNotNull(cm.activeNetwork)
        shadowOf(cm).networkCallbacks.forEach { it.onLinkPropertiesChanged(network, properties) }
    }

    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `private DNS that cannot be read is not known - never the state of the network before`() {
        val monitor = PrivateDnsMonitor(cm)
        monitor.start()
        assertEquals(StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)

        for (known in listOf(false, true)) {
            FlakyLinkProperties.strict = known
            report()
            val before = if (known) StrictPrivateDns.YES else StrictPrivateDns.NO
            assertEquals(before, monitor.network.value.privateDnsStrict)

            FlakyLinkProperties.privateDnsFails = true
            report()
            assertEquals("after $before", StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
            FlakyLinkProperties.privateDnsFails = false
        }

        FlakyLinkProperties.strict = false
        report()
        assertEquals("read again", StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
    }

    /** A server that is set but not in use, for instance out of reach: the filter must not be taken for good. */
    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `a private DNS server that is set but not in use is still strict`() {
        FlakyLinkProperties.strict = true
        FlakyLinkProperties.active = false
        val monitor = PrivateDnsMonitor(cm)
        monitor.start()
        assertEquals(StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)
    }

    /** What the phone's own setting says, for a monitor whose networks say nothing of private DNS. */
    private var mode: String? = null

    private fun monitorOfSetting() = PrivateDnsMonitor(cm, server = PrivateDnsServer(cm) { mode })

    /** Set since before the filter: the networks may say nothing of it, in any state they are. */
    @Test
    fun `a server in the phone's setting is strict whatever the networks say, and none of them too`() {
        mode = "hostname"
        val monitor = monitorOfSetting()
        monitor.start()
        assertEquals("before any report", StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)
        report()
        assertEquals("a report without it", StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)
        val network = checkNotNull(cm.activeNetwork)
        shadowOf(cm).networkCallbacks.forEach { it.onLost(network) }
        assertEquals("no network", StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)
    }

    @Test
    fun `a change of the phone's setting is seen at the next tick, both ways, with no report`() {
        val monitor = monitorOfSetting()
        monitor.start()
        for ((set, strict) in listOf("hostname" to StrictPrivateDns.YES, "opportunistic" to StrictPrivateDns.NO)) {
            mode = set
            monitor.readAgain()
            assertEquals(set, strict, monitor.network.value.privateDnsStrict)
        }
    }

    /** With Wi-Fi and mobile data at once only one of them may carry the name. */
    @Test
    fun `a server on a network that is not the default one is strict`() {
        val other = cm.allNetworks.first { it != cm.activeNetwork }
        val named = LinkProperties()
        LinkProperties::class.java
            .getMethod("setPrivateDnsServerName", String::class.java)
            .invoke(named, "dns.example")
        shadowOf(cm).setLinkProperties(other, named)
        val monitor = PrivateDnsMonitor(cm)
        monitor.start()
        assertEquals(StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)

        shadowOf(cm).setLinkProperties(other, LinkProperties())
        report()
        assertEquals("no longer", StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
    }

    /** The networks may say nothing of a server that is set: only the setting can say that there is none. */
    @Test
    fun `a setting that cannot be read is not known whatever the networks say, and is said once in the log`() {
        var refused = true
        val server = PrivateDnsServer(cm) { if (refused) throw SecurityException("refused") else "off" }
        val monitor = PrivateDnsMonitor(cm, server = server)
        monitor.start()
        assertEquals("at the start", StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
        report()
        repeat(3) { monitor.readAgain() }
        assertEquals("a report without it", StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
        val network = checkNotNull(cm.activeNetwork)
        shadowOf(cm).networkCallbacks.forEach { it.onLost(network) }
        assertEquals("no network", StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
        assertEquals(1, ShadowLog.getLogs().count { "private DNS setting" in it.msg })

        refused = false
        monitor.readAgain()
        assertEquals("read at the next tick", StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
    }

    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `a server on a network is a yes though the setting cannot be read`() {
        FlakyLinkProperties.strict = true
        val monitor = PrivateDnsMonitor(cm, server = PrivateDnsServer(cm) { throw SecurityException("refused") })
        monitor.start()
        assertEquals(StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)
    }

    @Test
    fun `each source counts on its own in what is published`() {
        val (no, yes, unknown) = StrictPrivateDns.entries
        val tracker = DefaultNetworkTracker()
        for (network in StrictPrivateDns.entries) {
            for (phone in StrictPrivateDns.entries) {
                tracker.onPrivateDns(network)
                tracker.onPhonePrivateDns(phone)
                val both = setOf(network, phone)
                val expected =
                    if (yes in both) {
                        yes
                    } else if (unknown in both) {
                        unknown
                    } else {
                        no
                    }
                assertEquals("network $network, phone $phone", expected, tracker.value.privateDnsStrict)
            }
        }
    }

    @Test
    fun `the setting is read from Android's own`() {
        val resolver = RuntimeEnvironment.getApplication().contentResolver
        for ((set, strict) in mapOf("hostname" to true, "opportunistic" to false, "off" to false)) {
            Settings.Global.putString(resolver, "private_dns_mode", set)
            assertEquals(set, strict, PrivateDnsServer(cm, resolver).isSet())
        }
    }

    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `private DNS is read on its own - DNS servers that cannot be read do not hide it`() {
        val monitor = PrivateDnsMonitor(cm)
        monitor.start()

        FlakyLinkProperties.strict = true
        FlakyLinkProperties.serversFail = true
        report()

        assertEquals(StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)
        assertEquals("the servers stay", listOf("192.0.2.53:53"), monitor.network.value.operatorDns)
    }

    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `the first read fails - not known, and no network is no`() {
        FlakyLinkProperties.privateDnsFails = true
        val monitor = PrivateDnsMonitor(cm)
        assertEquals("nothing read yet", StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)

        monitor.start()
        assertEquals(StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
        assertEquals("the servers are read all the same", listOf("192.0.2.53:53"), monitor.network.value.operatorDns)

        val network = checkNotNull(cm.activeNetwork)
        shadowOf(cm).networkCallbacks.forEach { it.onLost(network) }
        assertEquals(StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
    }

    @Test
    fun `a start with readable properties never passes through not known`() {
        val tracker = DefaultNetworkTracker()
        val seen = mutableListOf<StrictPrivateDns>()
        val scope = CoroutineScope(Dispatchers.Unconfined)
        scope.launch { tracker.network.collect { seen += it.privateDnsStrict } }

        PrivateDnsMonitor(cm, tracker).start()
        report()

        scope.cancel()
        assertEquals(setOf(StrictPrivateDns.NO), seen.toSet())
    }

    @Test
    @Config(shadows = [FailingDefaultRegistration::class])
    fun `a default network that cannot be followed is never a known no`() {
        val monitor = PrivateDnsMonitor(cm)

        monitor.start()

        assertEquals(StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
    }

    // Android may report nothing more of a network until it is left: not known would last as long.
    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `private DNS not known is read again once a minute, with no report of the network`() {
        for (strict in listOf(false, true)) {
            var now = 5_000L
            FlakyLinkProperties.privateDnsFails = true
            val monitor = PrivateDnsMonitor(cm, elapsedMs = { now })
            monitor.start()
            assertEquals(StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)

            now += 60_000
            monitor.readAgain()
            assertEquals("still unreadable", StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)

            FlakyLinkProperties.privateDnsFails = false
            FlakyLinkProperties.strict = strict
            now += 59_999
            monitor.readAgain()
            assertEquals("within the minute", StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)

            now += 1
            monitor.readAgain()
            val read = if (strict) StrictPrivateDns.YES else StrictPrivateDns.NO
            assertEquals(read, monitor.network.value.privateDnsStrict)
            assertEquals("the servers stay", listOf("192.0.2.53:53"), monitor.network.value.operatorDns)
            monitor.stop()
        }
    }

    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `private DNS that is known is not read again`() {
        for (strict in listOf(false, true)) {
            var now = 0L
            FlakyLinkProperties.strict = strict
            val monitor = PrivateDnsMonitor(cm, elapsedMs = { now })
            monitor.start()
            FlakyLinkProperties.reads = 0
            repeat(5) {
                now += 60_000
                monitor.readAgain()
            }
            assertEquals("strict=$strict", 0, FlakyLinkProperties.reads)
            monitor.stop()
        }
    }

    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `not known stays so while Android gives no network, and a loss is no`() {
        var now = 0L
        FlakyLinkProperties.privateDnsFails = true
        val monitor = PrivateDnsMonitor(cm, elapsedMs = { now })
        monitor.start()
        val network = cm.activeNetwork!!
        // None is given to an app whose network is blocked either: it does not say that there is none.
        shadowOf(cm).setActiveNetworkInfo(null)
        now += 60_000
        monitor.readAgain()
        assertEquals(StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
        shadowOf(cm).networkCallbacks.toList().forEach { it.onLost(network) }
        assertEquals(StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
    }

    @Test
    @Config(shadows = [FlakyLinkProperties::class])
    fun `a report that comes during the read again is the one that stays`() {
        var now = 0L
        FlakyLinkProperties.privateDnsFails = true
        val monitor = PrivateDnsMonitor(cm, elapsedMs = { now })
        monitor.start()
        FlakyLinkProperties.privateDnsFails = false
        FlakyLinkProperties.duringRead = {
            FlakyLinkProperties.duringRead = {}
            FlakyLinkProperties.strict = true
            report()
            FlakyLinkProperties.strict = false
        }
        now += 60_000
        monitor.readAgain()
        assertEquals(StrictPrivateDns.YES, monitor.network.value.privateDnsStrict)
    }

    @Test
    @Config(shadows = [LateDefaultRegistration::class])
    fun `a default network that could not be followed is asked for again, never after the stop`() {
        var now = 0L
        LateDefaultRegistration.refuse = true
        val monitor = PrivateDnsMonitor(cm, elapsedMs = { now })
        monitor.start()
        now += 60_000
        monitor.readAgain()
        assertEquals("refused again", StrictPrivateDns.UNKNOWN, monitor.network.value.privateDnsStrict)
        assertEquals("only the physical networks' callback", 1, shadowOf(cm).networkCallbacks.size)

        LateDefaultRegistration.refuse = false
        now += 60_000
        monitor.readAgain()
        assertEquals("both", 2, shadowOf(cm).networkCallbacks.size)
        assertEquals(StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
        monitor.stop()

        LateDefaultRegistration.refuse = true
        val stopped = PrivateDnsMonitor(cm, elapsedMs = { now })
        stopped.start()
        stopped.stop()
        LateDefaultRegistration.refuse = false
        now += 60_000
        stopped.readAgain()
        assertEquals("nothing left registered", 0, shadowOf(cm).networkCallbacks.size)
    }

    /** The first report may come before the call that asks for it has returned. */
    @Test
    @Config(shadows = [LateDefaultRegistration::class])
    fun `a report that comes at once is as known as any other`() {
        shadowOf(cm).setActiveNetworkInfo(null)
        LateDefaultRegistration.reportAtOnce = true
        val monitor = PrivateDnsMonitor(cm)
        monitor.start()
        assertEquals(StrictPrivateDns.NO, monitor.network.value.privateDnsStrict)
    }

    /** The addresses of the network's DNS servers say where the phone is: outside a debug build only their number. */
    @Test
    fun `the log says how many DNS servers, and which only in a debug build`() {
        // Unreadable capabilities: the report is always logged.
        shadowOf(cm).setNetworkCapabilities(checkNotNull(cm.activeNetwork), null)
        for (debug in listOf(true, false)) {
            ShadowLog.clear()
            PrivateDnsMonitor(cm, debug = debug).start()

            val lines = ShadowLog.getLogs().map { it.msg }.filter { it.startsWith("default network:") }
            assertTrue("logged", lines.isNotEmpty())
            for (line in lines) {
                assertEquals(line, debug, "192.0.2.53" in line)
                assertEquals(line, !debug, "reported DNS 1," in line)
            }
        }
    }
}

/** Link properties with one part that cannot be read, or with strict private DNS on. */
@Implements(LinkProperties::class)
class FlakyLinkProperties {
    @RealObject private lateinit var real: LinkProperties

    @Implementation
    fun isPrivateDnsActive(): Boolean = strict && active

    @Implementation
    fun getPrivateDnsServerName(): String? {
        reads++
        duringRead()
        check(!privateDnsFails) { "unreadable" }
        return "dns.example".takeIf { strict }
    }

    @Implementation
    fun getDnsServers(): List<InetAddress> {
        check(!serversFail) { "unreadable" }
        return Shadow.directlyOn(real, LinkProperties::class.java, "getDnsServers")
    }

    companion object {
        var strict = false

        /** Strict, but Android does not say that it is in use. */
        var active = true
        var privateDnsFails = false
        var serversFail = false
        var reads = 0
        var duringRead: () -> Unit = {}

        @Resetter
        @JvmStatic
        fun reset() {
            reads = 0
            duringRead = {}
            strict = false
            active = true
            privateDnsFails = false
            serversFail = false
        }
    }
}

/** A connectivity manager that refuses one more network request, as Android does past its per-app limit. */
@Implements(ConnectivityManager::class)
class FailingPhysicalRegistration : ShadowConnectivityManager() {
    @Implementation
    override fun registerNetworkCallback(
        request: NetworkRequest,
        networkCallback: ConnectivityManager.NetworkCallback,
    ): Unit = throw UnsupportedOperationException("too many network requests")
}

/** A connectivity manager that refuses the default network callback. */
@Implements(ConnectivityManager::class)
class FailingDefaultRegistration : ShadowConnectivityManager() {
    @Implementation
    override fun registerDefaultNetworkCallback(networkCallback: ConnectivityManager.NetworkCallback): Unit =
        throw UnsupportedOperationException("too many network requests")
}

/** A connectivity manager that refuses the default network callback for a time, or reports a network at once. */
@Implements(ConnectivityManager::class)
class LateDefaultRegistration : ShadowConnectivityManager() {
    @Implementation
    override fun registerDefaultNetworkCallback(networkCallback: ConnectivityManager.NetworkCallback) {
        if (refuse) throw UnsupportedOperationException("too many network requests")
        super.registerDefaultNetworkCallback(networkCallback)
        if (reportAtOnce) networkCallback.onLinkPropertiesChanged(ShadowNetwork.newInstance(1), LinkProperties())
    }

    companion object {
        var refuse = false
        var reportAtOnce = false

        fun accept() {
            refuse = false
            reportAtOnce = false
        }
    }
}
