// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FilterState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The lists are updated with the filter on, by «Actualizar ahora» and by the daily work: an attempt ends, and it
 * reached the server (whatever it said of the lists of this build). On Android 17 the app's default network is then
 * our own VPN.
 */
@RunWith(AndroidJUnit4::class)
class UpdateWithFilterOnTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val connectivity = checkNotNull(context.getSystemService(ConnectivityManager::class.java))
    private var scenario: ActivityScenario<MainActivity>? = null
    private val onlyUnmetered =
        runBlocking {
            graph.settings.settings
                .first()
                .updateOnlyUnmetered
        }

    @Before
    fun filterOn() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        scenario = ActivityScenario.launch(MainActivity::class.java)
        graph.filter.start()
        E2e.waitUntil("filter active", TIMEOUT_MS, diagnose = ::seen) {
            graph.filterStatus.state.value is FilterState.Active
        }
    }

    @After
    fun filterOff() {
        try {
            runBlocking { graph.settings.update { it.copy(updateOnlyUnmetered = onlyUnmetered) } }
            graph.filter.stop()
            E2e.waitUntil("filter off", TIMEOUT_MS) { graph.filterStatus.state.value == FilterState.Off }
        } finally {
            scenario?.close()
        }
    }

    private fun seen(): String {
        val caps = connectivity.activeNetwork?.let(connectivity::getNetworkCapabilities)
        val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        return "state=${graph.filterStatus.state.value} last=${graph.listsUpdater.lastResult.value} " +
            "default network: vpn=$vpn validated=$validated"
    }

    /** [attempt] ends one, and it got to the server; the runner's own network may fail it a time or two. */
    private fun reached(
        what: String,
        attempt: () -> Unit,
    ) {
        val results =
            generateSequence {
                val before = graph.listsUpdater.lastResult.value
                attempt()
                graph.listsUpdater.lastResult.value
                    .takeIf { it !== before }
                    ?.second
            }.take(ATTEMPTS)
        val result = results.firstOrNull { it != NO_NETWORK }
        E2e.log("$what with the filter on: $result; ${seen()}")
        assertNotNull("$what: no attempt got to the server; ${seen()}", result)
    }

    /** As the button does. */
    @Test
    fun update_now_ends_an_attempt_at_once() {
        var result: UpdateResult? = null
        for (attempt in 1..ATTEMPTS) {
            val before = graph.listsUpdater.lastResult.value
            runBlocking { graph.updateNow.request() }
            result =
                graph.listsUpdater.lastResult.value
                    .takeIf { it !== before }
                    ?.second
            if (result != null && result != NO_NETWORK) break
        }
        reached(result, "update now")
    }

    /** The daily work, enqueued anew so that it is due, over any network and, if the emulator has one, over Wi-Fi. */
    @Test
    fun the_daily_work_runs() {
        val wifi = UpdateNetworks(context).unmetered() != null
        for (only in listOfNotNull(false, true.takeIf { wifi })) {
            runBlocking { graph.settings.update { it.copy(updateOnlyUnmetered = only) } }
            var result: UpdateResult? = null
            for (attempt in 1..ATTEMPTS) {
                WorkManager
                    .getInstance(context)
                    .cancelUniqueWork(UpdateScheduler.PERIODIC)
                    .result
                    .get()
                val before = graph.listsUpdater.lastResult.value
                UpdateScheduler.schedule(context, only, filterOn = true)
                E2e.waitUntil("the daily work, only Wi-Fi=$only", TIMEOUT_MS, diagnose = ::seen) {
                    graph.listsUpdater.lastResult.value !== before
                }
                result =
                    graph.listsUpdater.lastResult.value
                        ?.second
                if (result != NO_NETWORK) break
            }
            reached(result, "daily work, only Wi-Fi=$only")
        }
    }

    private companion object {
        const val TIMEOUT_MS = 120_000L
        const val ATTEMPTS = 3
        val NO_NETWORK = UpdateResult.Failed(UpdateFailure.NETWORK)
    }
}
