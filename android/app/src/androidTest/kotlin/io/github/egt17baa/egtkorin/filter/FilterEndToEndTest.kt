// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.net.VpnService
import android.os.Build
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.BlockEventEntity
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.random.Random

/**
 * The real DNS filter end to end on the emulator (spec Plan 4 §6.8): the VPN service, the engine and the
 * snapshot bundled in the APK. VPN consent comes from `appops set <pkg> ACTIVATE_VPN allow`. The app
 * itself is outside its own VPN, so the queries are made by the shell user (`ping`, which resolves the
 * name through Android's resolver and prints the address it got), like any other app on the device.
 */
@RunWith(AndroidJUnit4::class)
class FilterEndToEndTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private var scenario: ActivityScenario<MainActivity>? = null

    @Before
    fun consentAndForeground() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        // In the foreground, so the foreground service may start on every API level.
        scenario = ActivityScenario.launch(MainActivity::class.java)
    }

    @After
    fun stopFilter() {
        graph.filter.stop()
        E2e.waitUntil("filter off", STATE_TIMEOUT_MS) { graph.filterStatus.state.value == FilterState.Off }
        scenario?.close()
    }

    @Test
    fun filter_blocks_domain_from_bundled_snapshot() {
        startFilter()
        val name = fresh(E2e.BLOCKED)
        val out = resolve(name)
        assertTrue("$name was not sinkholed by the filter:\n$out", SINKHOLE.containsMatchIn(out))
        E2e.log("blocked $name: ${out.lineSequence().firstOrNull()}")
    }

    @Test
    fun filter_allowed_domain_gets_answer_or_servfail() {
        startFilter()
        val out = resolve(ALLOWED)
        assertFalse("$ALLOWED was sinkholed:\n$out", SINKHOLE.containsMatchIn(out))
        val answered = ANSWERED.find(out)
        // Without network on the emulator the engine answers SERVFAIL after its upstream timeout.
        val failedCleanly = UNRESOLVED.containsMatchIn(out)
        assertTrue("$ALLOWED neither resolved nor failed cleanly:\n$out", answered != null || failedCleanly)
        E2e.log("allowed $ALLOWED: ${answered?.groupValues?.get(1) ?: "SERVFAIL/no answer"}")
        val state = graph.filterStatus.state.value
        assertTrue("filter left Active: $state", state is FilterState.Active)
    }

    @Test
    fun filter_stop_restores_system_resolution() {
        startFilter()
        assertTrue(SINKHOLE.containsMatchIn(resolve(fresh(E2e.BLOCKED))))
        val tunVisible = E2e.shell("ip addr").contains(VpnConfig.INTERFACE_V4)
        graph.filter.stop()
        E2e.waitUntil("filter off", STATE_TIMEOUT_MS) { graph.filterStatus.state.value == FilterState.Off }
        if (tunVisible) {
            E2e.waitUntil("tunnel interface gone", STATE_TIMEOUT_MS) {
                !E2e.shell("ip addr").contains(VpnConfig.INTERFACE_V4)
            }
        } else {
            E2e.log("`ip addr` does not list the tunnel on this image: interface check skipped")
        }
        E2e.waitUntil("system resolution without the filter", STATE_TIMEOUT_MS, pollMs = 500) {
            !SINKHOLE.containsMatchIn(resolve(fresh(E2e.BLOCKED)))
        }
    }

    /**
     * Task 9 Minor 4: how often `getConnectionOwnerUid` names the app behind a blocked query (Android 10+).
     * Measured and logged, not required: the event must be stored either way.
     */
    @Test
    fun blocked_queries_are_stored_and_attribution_is_measured() {
        assumeTrue("app attribution needs Android 10", Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
        startFilter()
        val since = System.currentTimeMillis()
        val names = List(ATTRIBUTION_QUERIES) { fresh(E2e.BLOCKED) }
        names.forEach { resolve(it) }
        var rows = emptyList<BlockEventEntity>()
        E2e.waitUntil("block events of the ${names.size} queries in the database", EVENTS_TIMEOUT_MS, pollMs = 250) {
            rows =
                runBlocking {
                    graph.db
                        .blockEvents()
                        .recent(RECENT)
                        .first()
                }.filter { it.timeMs >= since && it.domain in names }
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
            E2e.waitUntil("bypass reported", STATE_TIMEOUT_MS) { graph.filterStatus.privateDnsBypass.value }
        } finally {
            restore("private_dns_mode", mode)
            restore("private_dns_specifier", specifier)
        }
        E2e.waitUntil("bypass cleared", STATE_TIMEOUT_MS) { !graph.filterStatus.privateDnsBypass.value }
    }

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

    /** Turns the filter on and waits until it filters with every category's list installed. */
    private fun startFilter() {
        graph.filter.start()
        E2e.waitUntil("filter active with every list", START_TIMEOUT_MS) {
            val state = graph.filterStatus.state.value
            state is FilterState.Active && state.missing.isEmpty()
        }
    }

    /** Resolves [name] as the shell user; returns `ping`'s output (its first line names the address). */
    private fun resolve(name: String): String = E2e.shell("ping -c 1 -W 2 $name")

    private fun fresh(parent: String): String = "e2e${Random.nextInt(1_000_000)}.$parent"

    private companion object {
        const val ALLOWED = "example.com"
        const val START_TIMEOUT_MS = 60_000L
        const val STATE_TIMEOUT_MS = 30_000L
        const val EVENTS_TIMEOUT_MS = 20_000L
        const val ATTRIBUTION_QUERIES = 10
        const val RECENT = 500

        /** `PING name (0.0.0.0)` or `(::)`: the engine's block answer. */
        val SINKHOLE = Regex("""\((0\.0\.0\.0|::)\)""")

        /** `PING name (address)` with any other address. */
        val ANSWERED = Regex("""PING .*?\(([0-9a-fA-F.:]+)\)""")
        val UNRESOLVED =
            Regex("unknown host|Name or service not known|No address associated|Temporary failure|bad address")
    }
}
