// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import androidx.work.CoroutineWorker
import androidx.work.ListenableWorker
import androidx.work.ListenableWorker.Result
import androidx.work.NetworkType
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.TestWorkManager
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities

/** The updates do not hang on what Android says of our own VPN, and «solo con Wi-Fi» holds all the same. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class UpdateWorkerTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val networks = UpdateNetworks(connectivity)
    private val ran = mutableListOf<Network?>()
    private var outcome: UpdateResult = UpdateResult.UpToDate

    @Before
    fun noNetworks() {
        shadowOf(connectivity).clearAllNetworks()
        TestWorkManager.ensure(context, NeverDone)
    }

    /** In place of the worker itself: nothing is downloaded, and the work stays in the queue. */
    private object NeverDone : WorkerFactory() {
        override fun createWorker(
            appContext: Context,
            workerClassName: String,
            workerParameters: WorkerParameters,
        ): ListenableWorker? {
            val ours = workerClassName == UpdateWorker::class.java.name
            return if (ours) Later(appContext, workerParameters) else null
        }
    }

    private class Later(
        context: Context,
        params: WorkerParameters,
    ) : CoroutineWorker(context, params) {
        override suspend fun doWork() = Result.retry()
    }

    private fun network(
        id: Int,
        transport: Int,
        vararg capabilities: Int,
    ): Network {
        val caps = ShadowNetworkCapabilities.newInstance()
        for (c in ALL) if (c in capabilities) shadowOf(caps).addCapability(c) else shadowOf(caps).removeCapability(c)
        shadowOf(caps).addTransportType(transport)
        return ShadowNetwork.newInstance(id).also {
            shadowOf(connectivity).addNetwork(it, null)
            shadowOf(connectivity).setNetworkCapabilities(it, caps)
        }
    }

    private fun update(onlyUnmetered: Boolean): Result =
        runBlocking {
            updateOver(networks, onlyUnmetered) {
                ran += it
                outcome
            }
        }

    @Test
    fun it_runs_over_a_network_that_android_has_not_validated() {
        network(1, NetworkCapabilities.TRANSPORT_CELLULAR, INTERNET)
        assertEquals(Result.success(), update(onlyUnmetered = false))
        assertEquals("the usual way, tied to none", listOf<Network?>(null), ran)
    }

    @Test
    fun without_a_network_it_waits_and_our_vpn_is_not_one() {
        assertEquals(Result.retry(), update(onlyUnmetered = false))
        network(1, NetworkCapabilities.TRANSPORT_VPN, INTERNET, VALIDATED, UNMETERED)
        network(2, NetworkCapabilities.TRANSPORT_WIFI, VALIDATED, UNMETERED) // of the home, with no way out
        assertEquals(Result.retry(), update(onlyUnmetered = false))
        assertEquals(Result.retry(), update(onlyUnmetered = true))
        assertTrue(ran.isEmpty())
    }

    @Test
    fun only_with_wifi_it_never_runs_over_mobile_data() {
        network(1, NetworkCapabilities.TRANSPORT_CELLULAR, INTERNET, VALIDATED)
        network(2, NetworkCapabilities.TRANSPORT_VPN, INTERNET, VALIDATED, UNMETERED)
        assertEquals(Result.retry(), update(onlyUnmetered = true))
        assertTrue(ran.isEmpty())
    }

    @Test
    fun only_with_wifi_it_is_tied_to_the_wifi_found() {
        network(1, NetworkCapabilities.TRANSPORT_CELLULAR, INTERNET, VALIDATED)
        network(2, NetworkCapabilities.TRANSPORT_WIFI, INTERNET, UNMETERED)
        val good = network(3, NetworkCapabilities.TRANSPORT_WIFI, INTERNET, VALIDATED, UNMETERED)
        assertEquals(Result.success(), update(onlyUnmetered = true))
        assertEquals(listOf<Network?>(good), ran)
    }

    @Test
    fun a_passing_failure_is_tried_again_and_another_is_not() {
        network(1, NetworkCapabilities.TRANSPORT_WIFI, INTERNET)
        outcome = UpdateResult.Failed(UpdateFailure.NETWORK)
        assertEquals(Result.retry(), update(onlyUnmetered = false))
        outcome = UpdateResult.Failed(UpdateFailure.BAD_SIGNATURE)
        assertEquals(Result.failure(), update(onlyUnmetered = false))
    }

    @Test
    fun networks_that_cannot_be_read_do_not_stop_the_attempt_of_a_person() {
        val unreadable = UpdateNetworks(null as ConnectivityManager?)
        assertTrue(unreadable.connected())
        assertNull("but are no Wi-Fi", unreadable.unmetered())
    }

    private fun work(name: String): WorkInfo =
        WorkManager
            .getInstance(context)
            .getWorkInfosForUniqueWork(name)
            .get()
            .single { !it.state.isFinished }

    private fun daily(
        onlyUnmetered: Boolean,
        filterOn: Boolean,
    ): WorkInfo {
        UpdateScheduler.schedule(context, onlyUnmetered, filterOn)
        return work(UpdateScheduler.PERIODIC)
    }

    /** The defect: with the filter on, the app's default network may be our own VPN, never validated. */
    @Test
    fun with_the_filter_on_no_work_waits_for_what_android_says_of_the_network() {
        for (onlyUnmetered in listOf(true, false)) {
            val on = daily(onlyUnmetered, filterOn = true)
            assertEquals(NetworkType.NOT_REQUIRED, on.constraints.requiredNetworkType)
            assertTrue(on.constraints.requiresBatteryNotLow())
        }
        runBlocking { UpdateScheduler.queueNow(context, filterOn = true) }
        assertEquals(NetworkType.NOT_REQUIRED, work(UpdateScheduler.NOW).constraints.requiredNetworkType)
    }

    @Test
    fun with_the_filter_off_android_wakes_it_with_its_network() {
        assertEquals(NetworkType.UNMETERED, daily(true, filterOn = false).constraints.requiredNetworkType)
        assertEquals(NetworkType.CONNECTED, daily(false, filterOn = false).constraints.requiredNetworkType)
        runBlocking { UpdateScheduler.queueNow(context, filterOn = false) }
        assertEquals(NetworkType.CONNECTED, work(UpdateScheduler.NOW).constraints.requiredNetworkType)
    }

    /** One that failed hours ago waits longer and longer: a new request is not lost behind it. */
    @Test
    fun a_new_request_takes_the_place_of_one_that_waits() =
        runBlocking {
            UpdateScheduler.queueNow(context, filterOn = true)
            val first = work(UpdateScheduler.NOW).id
            UpdateScheduler.queueNow(context, filterOn = true)
            assertNotEquals(first, work(UpdateScheduler.NOW).id)
            UpdateScheduler.dropQueued(context)
            val left = WorkManager.getInstance(context).getWorkInfosForUniqueWork(UpdateScheduler.NOW).get()
            assertTrue("$left", left.all { it.state.isFinished })
        }

    private companion object {
        const val INTERNET = NetworkCapabilities.NET_CAPABILITY_INTERNET
        const val VALIDATED = NetworkCapabilities.NET_CAPABILITY_VALIDATED
        const val UNMETERED = NetworkCapabilities.NET_CAPABILITY_NOT_METERED
        val ALL = listOf(INTERNET, VALIDATED, UNMETERED)
    }
}
