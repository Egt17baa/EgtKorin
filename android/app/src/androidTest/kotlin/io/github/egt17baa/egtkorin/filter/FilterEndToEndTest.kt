// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.BlockEventEntity
import io.github.egt17baa.egtkorin.settings.Upstream
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress

/**
 * The real DNS filter end to end on the emulator (spec Plan 4 §6.8): the VPN service, the engine and the
 * snapshot bundled in the APK. VPN consent comes from `appops set <pkg> ACTIVATE_VPN allow`. The app
 * itself is outside its own VPN, so the queries are made by the shell user (`ping`, which resolves the
 * name through Android's resolver and prints the address it got), like any other app on the device.
 * Android caches answers per network and every start of the filter is a new VPN network, so a name
 * queried again in another test is asked again.
 */
@RunWith(AndroidJUnit4::class)
class FilterEndToEndTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val connectivity = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
    private var scenario: ActivityScenario<MainActivity>? = null

    /** When [startFilter] turned the filter on: every block event of this test's VPN network is newer. */
    private var filterStartMs = Long.MAX_VALUE

    @Before
    fun consentAndForeground() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        // In the foreground, so the foreground service may start on every API level.
        scenario = ActivityScenario.launch(MainActivity::class.java)
    }

    @After
    fun stopFilter() {
        try {
            graph.filter.stop()
            waitForState("filter off") { it == FilterState.Off }
        } finally {
            scenario?.close()
        }
    }

    @Test
    fun filter_blocks_domain_from_bundled_snapshot() {
        startFilter()
        val out = resolveBlocked(E2e.BLOCKED)
        E2e.log("blocked ${E2e.BLOCKED}: ${out.lineSequence().firstOrNull()}")
    }

    @Test
    fun filter_allowed_domain_gets_answer_or_servfail() {
        startFilter()
        val out = resolve(ALLOWED)
        assertFalse("$ALLOWED was sinkholed:\n$out", SINKHOLE.containsMatchIn(out))
        val answered = ANSWERED.find(out)
        // Without network on the emulator the engine answers SERVFAIL after its upstream timeout.
        // Before Android 12 only stdout is read: a name ping cannot resolve prints nothing there.
        val silent = Build.VERSION.SDK_INT < Build.VERSION_CODES.S && out.isEmpty()
        val failedCleanly = UNRESOLVED.containsMatchIn(out) || silent
        assertTrue("$ALLOWED neither resolved nor failed cleanly:\n$out", answered != null || failedCleanly)
        E2e.log("allowed $ALLOWED: ${answered?.groupValues?.get(1) ?: "SERVFAIL/no answer"}")
        val state = graph.filterStatus.state.value
        assertTrue("filter left Active: $state", state is FilterState.Active)
    }

    /**
     * After the stop no VPN network is left and Android's own resolver answers again: a blocked name gets
     * its real address (the emulator reaches the internet through the runner).
     */
    @Test
    fun filter_stop_restores_system_resolution() {
        startFilter()
        val blocked = E2e.blockedName(1)
        resolveBlocked(blocked)
        E2e.waitUntil("a VPN network while the filter is on", STATE_TIMEOUT_MS, diagnose = ::diagnostics) {
            vpnNetworks().isNotEmpty()
        }

        graph.filter.stop()
        waitForState("filter off") { it == FilterState.Off }
        E2e.waitUntil("no VPN network left", STATE_TIMEOUT_MS, diagnose = ::diagnostics) { vpnNetworks().isEmpty() }
        var after = ""
        E2e.waitUntil("a real answer from the system resolver", STATE_TIMEOUT_MS, pollMs = 500, diagnose = {
            "last answer:\n$after\n${diagnostics()}"
        }) {
            after = resolve(blocked)
            ANSWERED.containsMatchIn(after) && !SINKHOLE.containsMatchIn(after)
        }
        E2e.log("after the stop $blocked: ${after.lineSequence().firstOrNull()}")
    }

    /**
     * Off and on again at once: the start reaches the old service while Android still holds its VPN
     * binding (the instance is shutting down). Whatever the timing, the filter must end Active on a new
     * VPN network and answer a blocked name with the sinkhole.
     */
    @Test
    fun quick_off_on_ends_active() {
        startFilter()
        graph.filter.stop()
        waitForState("filter off") { it == FilterState.Off }
        startFilter() // no wait for the old instance to go: the race this test is about
        E2e.waitUntil("a VPN network after the restart", STATE_TIMEOUT_MS, diagnose = ::diagnostics) {
            vpnNetworks().isNotEmpty()
        }
        val blocked = E2e.blockedName(2)
        val out = resolveBlocked(blocked)
        E2e.log("after a quick off/on $blocked: ${out.lineSequence().firstOrNull()}")
        val state = graph.filterStatus.state.value
        assertTrue("filter left Active: $state", state is FilterState.Active)
    }

    /**
     * Task 9 Minor 4: how often `getConnectionOwnerUid` names the app behind a blocked query (Android 10+).
     * Measured and logged, not required: the event must be stored either way.
     */
    @Test
    fun blocked_queries_are_stored_and_attribution_is_measured() {
        assumeTrue("app attribution needs Android 10", Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
        startFilter()
        // Distinct names; and events since the filter's start, not since the queries: Android caches answers
        // per network, for every app on it, so a name another app (e.g. Google Play services, which asks for
        // pagead2.googlesyndication.com by itself) resolved on this VPN network a moment earlier is answered
        // from that cache and its only event is the other app's. Either way the filter answered the name on
        // this network, which is new for this test.
        val names = E2e.BLOCKED_NAMES.take(ATTRIBUTION_QUERIES)
        names.forEach { resolve(it) } // startFilter() made sure the shell's queries reach the filter
        var rows = emptyList<BlockEventEntity>()
        E2e.waitUntil(
            "block events of the ${names.size} queries in the database",
            EVENTS_TIMEOUT_MS,
            pollMs = 250,
            diagnose = { "stored: ${rows.map { it.domain }}\n${eventsOf(names)}\n${diagnostics()}" },
        ) {
            rows = blockEvents(filterStartMs).filter { it.domain in names }
            rows.map { it.domain }.toSet().size == names.size
        }
        val attributed = rows.count { it.appUid != null }
        val owners = rows.mapNotNull { it.appLabel ?: it.appUid?.toString() }.toSet()
        E2e.log("attribution: $attributed of ${rows.size} block events (API ${Build.VERSION.SDK_INT}), owners=$owners")
    }

    /** Android 9+: strict private DNS bypasses the filter; the service must say so (privateDnsBypass). */
    @Test
    fun strict_private_dns_is_reported_as_bypass() {
        assumeTrue("private DNS needs Android 9", Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        startFilter()
        val mode = E2e.shell("settings get global private_dns_mode").trim()
        val specifier = E2e.shell("settings get global private_dns_specifier").trim()
        try {
            E2e.shell("settings put global private_dns_specifier dns.google")
            E2e.shell("settings put global private_dns_mode hostname")
            E2e.waitUntil("bypass reported", STATE_TIMEOUT_MS, diagnose = ::diagnostics) {
                graph.filterStatus.privateDnsBypass.value
            }
        } finally {
            restore("private_dns_mode", mode)
            restore("private_dns_specifier", specifier)
        }
        E2e.waitUntil("bypass cleared", STATE_TIMEOUT_MS, diagnose = ::diagnostics) {
            !graph.filterStatus.privateDnsBypass.value
        }
    }

    /**
     * Final review I5: «Operador» on Android 17+ without `ACCESS_LOCAL_NETWORK`, as in the release and prueba
     * builds (which do not declare it). The emulator network's DNS (10.0.2.3) is a private address: if local
     * network protection refused the engine's packets to it, every allowed name would get SERVFAIL and the
     * device would have no DNS while the filter is on. CI runs this alone, after `pm revoke` (revoking kills
     * the app's process, so it cannot be done from here); every other run skips it.
     */
    @Test
    fun operator_dns_works_without_local_network_permission() {
        assumeTrue("CI's run after pm revoke only", E2e.localNetworkRevokedRun())
        assumeTrue("local network protection is Android 17+", E2e.hasLocalNetworkProtection())
        if (E2e.localNetworkGranted()) {
            fail("ACCESS_LOCAL_NETWORK still granted after pm revoke\n${E2e.networkDiagnostics()}")
        }
        val dns = operatorDns()
        val local = dns.filter { it.isSiteLocalAddress }
        E2e.log("operator DNS of the default network: $dns")
        if (local.isEmpty()) fail("no private DNS address on the default network ($dns): the test would prove nothing")
        // How the platform treats this app's own socket to that address (measured, not required).
        E2e.log("direct query from the app to ${local.first().hostAddress}:53: ${E2e.probeDns(local.first(), ALLOWED)}")
        // What a default network callback delivers to this app, next to the getter (measured, not required).
        E2e.log("DNS in a default network callback: ${callbackDns()}")
        val before =
            runBlocking {
                graph.settings.stored
                    .first()
                    .upstream
            }
        runBlocking { graph.settings.update { it.copy(upstream = Upstream.OPERATOR) } }
        try {
            startFilter()
            E2e.waitUntil("the operator's DNS in use (no Quad9 stand-in)", STATE_TIMEOUT_MS / 2, diagnose = {
                "operator DNS seen by the app now: ${operatorDns()}, in a callback: ${callbackDns()}\n${diagnostics()}"
            }) { !graph.filterStatus.operatorFallback.value }
            var out = ""
            var name = ""
            var attempt = 0
            E2e.waitUntil("a real answer through the operator's DNS", STATE_TIMEOUT_MS, pollMs = 500, diagnose = {
                "last answer for $name:\n$out\n${E2e.networkDiagnostics()}\n${diagnostics()}"
            }) {
                // A different name each time: the system resolver would answer a repeat from its cache.
                name = OPERATOR_NAMES[attempt++ % OPERATOR_NAMES.size]
                out = resolve(name)
                ANSWERED.containsMatchIn(out) && !SINKHOLE.containsMatchIn(out)
            }
            E2e.log("operator mode without ACCESS_LOCAL_NETWORK, $name: ${out.lineSequence().firstOrNull()}")
            val state = graph.filterStatus.state.value
            assertTrue("filter left Active: $state", state is FilterState.Active)
        } finally {
            runBlocking { graph.settings.update { it.copy(upstream = before) } }
        }
    }

    /** The DNS servers of the default network as a default network callback delivers them (5 s at most). */
    private fun callbackDns(): String {
        val seen = java.util.concurrent.LinkedBlockingQueue<String>()
        val callback =
            object : ConnectivityManager.NetworkCallback() {
                override fun onLinkPropertiesChanged(
                    network: Network,
                    linkProperties: android.net.LinkProperties,
                ) {
                    seen.offer("${linkProperties.dnsServers} (network $network)")
                }
            }
        connectivity.registerDefaultNetworkCallback(callback)
        return try {
            seen.poll(CALLBACK_WAIT_S, java.util.concurrent.TimeUnit.SECONDS) ?: "no callback in $CALLBACK_WAIT_S s"
        } finally {
            connectivity.unregisterNetworkCallback(callback)
        }
    }

    /** DNS servers of the default network, read before the filter is on (the app is outside its VPN anyway). */
    private fun operatorDns(): List<InetAddress> =
        connectivity.activeNetwork
            ?.let { connectivity.getLinkProperties(it) }
            ?.dnsServers
            .orEmpty()

    private fun restore(
        key: String,
        value: String,
    ) {
        if (value == "null" || value.isEmpty()) {
            E2e.shell("settings delete global $key")
        } else {
            E2e.shell("settings put global $key $value")
        }
    }

    /**
     * Turns the filter on and waits until it filters with every category's list installed, then until the
     * shell's queries reach it. Android may still send a query issued right after the VPN came up through
     * the previous default network (seen on API 37: a real address while the VPN network was listed), so
     * a warm-up name is resolved until ping gets the sinkhole and the filter has stored the name's event.
     */
    private fun startFilter() {
        filterStartMs = System.currentTimeMillis()
        graph.filter.start()
        waitForState("filter active with every list", START_TIMEOUT_MS) {
            it is FilterState.Active && it.missing.isEmpty()
        }
        var out = ""
        E2e.waitUntil("the shell's queries reach the filter", EVENTS_TIMEOUT_MS, pollMs = 500, diagnose = {
            "last answer:\n$out\n${diagnostics()}"
        }) {
            out = resolve(WARM_UP)
            SINKHOLE.containsMatchIn(out) && hasEvent(WARM_UP)
        }
    }

    /**
     * Resolves the blocked [name] once as the shell user (after [startFilter]: through the filter) and
     * requires the sinkhole and a stored block event for it since the filter was turned on: this test's VPN
     * network is new, so whoever asked first on it, this query or another app's (see the attribution test
     * about answers cached for every app), the filter answered the name. Returns `ping`'s output.
     */
    private fun resolveBlocked(name: String): String {
        val out = resolve(name)
        if (!SINKHOLE.containsMatchIn(out)) fail("$name was not sinkholed:\n$out\n${diagnostics()}")
        E2e.waitUntil("a block event for $name", EVENTS_TIMEOUT_MS, pollMs = 250, diagnose = {
            "${eventsOf(listOf(name))}\n${diagnostics()}"
        }) { hasEvent(name) }
        return out
    }

    private fun hasEvent(name: String): Boolean = blockEvents(filterStartMs).any { it.domain == name }

    /** Every stored event of [names], whenever it happened: time, UID and app, for a failed wait. */
    private fun eventsOf(names: List<String>): String =
        blockEvents(0)
            .filter { it.domain in names }
            .joinToString("\n", prefix = "events of these names (filter on at $filterStartMs):\n") {
                "${it.timeMs} ${it.domain} uid=${it.appUid} app=${it.appLabel}"
            }

    private fun blockEvents(since: Long): List<BlockEventEntity> =
        runBlocking {
            graph.db
                .blockEvents()
                .recent(RECENT)
                .first()
        }.filter { it.timeMs >= since }

    private fun waitForState(
        what: String,
        timeoutMs: Long = STATE_TIMEOUT_MS,
        condition: (FilterState) -> Boolean,
    ) = E2e.waitUntil(what, timeoutMs, diagnose = ::diagnostics) { condition(graph.filterStatus.state.value) }

    /** Resolves [name] as the shell user; returns `ping`'s output (its first line names the address). */
    private fun resolve(name: String): String = E2e.shellWithErrors("ping -c 1 -W 2 $name")

    /** The VPN networks Android knows of (the filter's tunnel while it is on). */
    @Suppress("DEPRECATION") // allNetworks: the only list of every network, the app's own VPN included
    private fun vpnNetworks(): List<Network> =
        connectivity.allNetworks.filter {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }

    /** What a failed wait reports: the filter's status, the VPN networks and the service as Android sees it. */
    private fun diagnostics(): String {
        val service =
            E2e
                .shell("dumpsys activity services ${context.packageName}")
                .lineSequence()
                .take(DIAGNOSTIC_LINES)
                .joinToString("\n")
        val vpn =
            E2e
                .shell("dumpsys connectivity")
                .lineSequence()
                .filter { "VPN" in it }
                .take(DIAGNOSTIC_LINES)
                .joinToString("\n")
        val status = graph.filterStatus
        return "state=${status.state.value} bypass=${status.privateDnsBypass.value} " +
            "vpnNetworks=${vpnNetworks()}\nservice:\n$service\nconnectivity (VPN lines):\n$vpn"
    }

    private companion object {
        const val ALLOWED = "example.com"

        /** Real names in no bundled list, for the «Operador» test (one per attempt). */
        val OPERATOR_NAMES =
            listOf("example.net", "example.org", "www.iana.org", "www.wikipedia.org", "www.example.com")
        const val START_TIMEOUT_MS = 60_000L
        const val STATE_TIMEOUT_MS = 30_000L
        const val EVENTS_TIMEOUT_MS = 20_000L
        const val ATTRIBUTION_QUERIES = 10
        const val RECENT = 500
        const val DIAGNOSTIC_LINES = 40
        const val CALLBACK_WAIT_S = 5L

        /** Not among the names the tests block ([E2e.BLOCKED_NAMES] up to [ATTRIBUTION_QUERIES]). */
        val WARM_UP = E2e.BLOCKED_NAMES.last()

        /**
         * The engine's block answer as `ping` prints it: `0.0.0.0` / `::`, or the loopback address, since
         * ping (iputils) replaces an unspecified destination with its source address (`127.0.0.1`, seen on
         * API 26 and 37). Only checked after the filter's block event for the name is stored.
         */
        val SINKHOLE = Regex("""\((0\.0\.0\.0|::|127\.0\.0\.1|::1)\)""")

        /** `PING name (address)` with any other address. */
        val ANSWERED = Regex("""PING .*?\(([0-9a-fA-F.:]+)\)""")
        val UNRESOLVED =
            Regex("unknown host|Name or service not known|No address associated|Temporary failure|bad address")
    }
}
