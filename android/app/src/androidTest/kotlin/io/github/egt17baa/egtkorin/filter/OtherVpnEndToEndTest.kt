// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.atomic.AtomicReference

/**
 * The VPN of another app ([OtherVpnActivity], of the test package) connected, and the filter left on but not running:
 * nothing of ours takes its place by itself, and the switch does.
 */
@RunWith(AndroidJUnit4::class)
class OtherVpnEndToEndTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val connectivity = checkNotNull(context.getSystemService(ConnectivityManager::class.java))

    @Suppress("DEPRECATION") // allNetworks: the only public list of them
    private fun vpns(): List<Network> =
        connectivity.allNetworks.filter {
            connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }

    private fun consent(mode: String) {
        // Ours stays given: that is what lets `prepare` disconnect the other one.
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        E2e.shell("appops set $TEST_PACKAGE ACTIVATE_VPN $mode")
    }

    private fun otherVpn(
        stop: Boolean,
        half: String = "no",
    ) {
        E2e.wakeAndUnlock()
        val extra = "--ez ${OtherVpnActivity.EXTRA_STOP} $stop --es ${OtherVpnActivity.EXTRA_HALF} $half"
        E2e.shell("am start -W $extra -n $TEST_PACKAGE/${OtherVpnActivity::class.java.name}")
    }

    @Before
    fun leftOnAndNotRunning() {
        consent("allow")
        graph.filter.stop()
        E2e.waitUntil("no VPN", TIMEOUT_MS) { graph.filterStatus.state.value == FilterState.Off && vpns().isEmpty() }
        otherVpn(stop = false)
        E2e.waitUntil("the other app's VPN", TIMEOUT_MS) { vpns().size == 1 }
        runBlocking { graph.settings.update { it.copy(filterEnabled = true, pausedUntilMs = 0) } }
    }

    @After
    fun everythingOff() {
        graph.filter.stop()
        otherVpn(stop = true)
        consent("default")
        E2e.waitUntil("no VPN left", TIMEOUT_MS) {
            graph.filterStatus.state.value == FilterState.Off && vpns().isEmpty()
        }
    }

    @Test
    fun opening_the_app_does_not_disconnect_another_vpn_and_the_switch_does() {
        val other = vpns()
        ActivityScenario.launch(MainActivity::class.java).use {
            val outcome = AtomicReference<ResumeOutcome>()
            // After the one of the app open.
            runBlocking { graph.filter.resumeIfWanted(ResumeCause.APP) { outcome.set(it) }.join() }
            assertEquals(ResumeOutcome.OTHER_VPN, outcome.get())
            val until = SystemClock.elapsedRealtime() + WATCHED_MS
            while (SystemClock.elapsedRealtime() < until) {
                assertEquals("the other VPN is still there", other, vpns())
                assertEquals(FilterState.Off, graph.filterStatus.state.value)
                SystemClock.sleep(POLL_MS)
            }

            // The control, and what the switch does: with the consent given, asking for it is enough to take its place.
            assertNull("VPN consent still needed after appops", graph.filter.prepareIntent())
            E2e.waitUntil("the other VPN gone", TIMEOUT_MS) { other.single() !in vpns() }
            graph.filter.start()
            E2e.waitUntil("filter active", TIMEOUT_MS, diagnose = { "${graph.filterStatus.state.value}" }) {
                graph.filterStatus.state.value is FilterState.Active
            }
        }
        E2e.log(
            "OtherVpnEndToEndTest passed opening_the_app_does_not_disconnect_another_vpn_and_the_switch_does " +
                "(API ${Build.VERSION.SDK_INT})",
        )
    }

    /** What the phone's start does: the two VPNs begin at once, and the other one has no network yet when we look. */
    private fun startBesideOneThatConnects(): ResumeOutcome {
        otherVpn(stop = true)
        E2e.waitUntil("the other VPN gone", TIMEOUT_MS) { vpns().isEmpty() }
        otherVpn(stop = false, half = "ask")
        val outcome = AtomicReference<ResumeOutcome>()
        runBlocking { graph.filter.resumeAfterBoot(ResumeCause.BOOT) { outcome.set(it) }.join() }
        return outcome.get()
    }

    @Test
    fun a_vpn_that_is_still_connecting_is_not_cut_off_once_the_filter_gave_way() {
        val outcome = AtomicReference<ResumeOutcome>()
        runBlocking { graph.filter.resumeIfWanted(ResumeCause.CHECK) { outcome.set(it) }.join() }
        assertEquals(ResumeOutcome.OTHER_VPN, outcome.get())
        assertEquals(ResumeOutcome.GAVE_WAY, startBesideOneThatConnects())
        otherVpn(stop = false, half = "connect")
        E2e.waitUntil("the other app's VPN, which asked before", TIMEOUT_MS) { vpns().size == 1 }
        assertEquals(FilterState.Off, graph.filterStatus.state.value)

        // The control: with nothing to give way to, the filter takes the place and the other one cannot connect.
        graph.filter.stop()
        E2e.waitUntil("forgotten", TIMEOUT_MS) { runBlocking { graph.gaveWay.read() } == false }
        runBlocking { graph.settings.update { it.copy(filterEnabled = true, pausedUntilMs = 0) } }
        assertEquals(ResumeOutcome.STARTED, startBesideOneThatConnects())
        E2e.waitUntil("filter active", TIMEOUT_MS, diagnose = { "${graph.filterStatus.state.value}" }) {
            graph.filterStatus.state.value is FilterState.Active
        }
        val ours = vpns()
        otherVpn(stop = false, half = "connect")
        val until = SystemClock.elapsedRealtime() + WATCHED_MS
        while (SystemClock.elapsedRealtime() < until) {
            assertEquals("only ours", ours, vpns())
            SystemClock.sleep(POLL_MS)
        }
        E2e.log(
            "OtherVpnEndToEndTest passed a_vpn_that_is_still_connecting_is_not_cut_off_once_the_filter_gave_way " +
                "(API ${Build.VERSION.SDK_INT})",
        )
    }

    private companion object {
        const val TEST_PACKAGE = "io.github.egt17baa.egtkorin.test"
        const val TIMEOUT_MS = 60_000L
        const val WATCHED_MS = 5_000L
        const val POLL_MS = 250L
    }
}
