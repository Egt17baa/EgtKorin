// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.content.Context
import android.net.Network
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.ListenableWorker.Result
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.await
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.data.purgeExpired
import kotlinx.coroutines.flow.first
import java.util.concurrent.TimeUnit

/** Runs one [ListsUpdater.runOnce] of the app's single updater, if there is a network it may use. */
class UpdateWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val graph = (applicationContext as EgtKorinApplication).graph
        // Filter on or off. Not the only one that cleans: BlockLogWorker does too.
        graph.db.blockEvents().purgeExpired(System.currentTimeMillis())
        val anyNetwork = inputData.getBoolean(UpdateScheduler.ANY_NETWORK, false)
        val onlyUnmetered = !anyNetwork && graph.updateOnlyUnmetered()
        val networks = UpdateNetworks(applicationContext)
        return updateOver(networks, onlyUnmetered, graph.filterEnabled()) { network ->
            graph.listsUpdater.runOnce(network?.let(::HttpsListsDownloader))
        }.also {
            if (leavesNothingToAsk(it, anyNetwork)) UpdateScheduler.dropQueued(applicationContext)
            if (it != Result.retry()) graph.updateNow.forgetWaiting()
        }
    }
}

/** After a daily update that went well, one that the person asked for and still waits would only ask again. */
internal fun leavesNothingToAsk(
    result: Result,
    askedFor: Boolean,
): Boolean = result == Result.success() && !askedFor

/**
 * One [run] if the phone has a network for it, else later. The worker looks for itself: what WorkManager asks of the
 * network it asks of the app's default one, which with the filter on may be our own VPN ([UpdateNetworks]). With
 * [onlyUnmetered] the download is tied to the unmetered network it found, so it cannot go over a metered one.
 */
internal suspend fun updateOver(
    networks: UpdateNetworks,
    onlyUnmetered: Boolean,
    filterOn: Boolean,
    run: suspend (Network?) -> UpdateResult,
): Result {
    val unmetered = if (onlyUnmetered) networks.unmetered(filterOn) else null
    if (if (onlyUnmetered) unmetered == null else !networks.connected()) return Result.retry()
    val validated = networks.validated(unmetered)
    return when (val result = run(unmetered)) {
        UpdateResult.UpToDate, is UpdateResult.Updated -> Result.success()

        // Transient, or over a network that may answer for another (a hotel's sign-in page): WorkManager retries with
        // backoff. Anything else waits for the next period.
        is UpdateResult.Failed -> if (result.reason.transient || !validated) Result.retry() else Result.failure()
    }
}

/**
 * Schedules [UpdateWorker] (spec §6.2). With the filter on, no work asks WorkManager for a network: it would wait for
 * the app's default one to be validated, and Android 17 says that one is our VPN. The worker looks itself.
 */
object UpdateScheduler {
    const val PERIODIC = "lists-update"
    const val NOW = "lists-update-now"

    /** Input of [UpdateWorker]: asked for by the person, over any network. */
    const val ANY_NETWORK = "any-network"
    private const val PERIOD_HOURS = 24L
    private const val LOOK_AGAIN_MINUTES = 30L

    /**
     * The single periodic update, every 24 h, with the battery not low and on an unmetered network
     * (Wi-Fi) if [onlyUnmetered], else on any connected network. Re-scheduling replaces the
     * constraints of the existing work ([ExistingPeriodicWorkPolicy.UPDATE]) without resetting it. With the filter on
     * ([filterOn]) and no such network, it looks again after 30 minutes, then 60, 90… up to 5 h.
     */
    fun schedule(
        context: Context,
        onlyUnmetered: Boolean,
        filterOn: Boolean,
    ) {
        val network = if (onlyUnmetered) NetworkType.UNMETERED else NetworkType.CONNECTED
        val request =
            PeriodicWorkRequestBuilder<UpdateWorker>(PERIOD_HOURS, TimeUnit.HOURS)
                .setConstraints(asking(network, filterOn).setRequiresBatteryNotLow(true).build())
                .apply {
                    if (filterOn) setBackoffCriteria(BackoffPolicy.LINEAR, LOOK_AGAIN_MINUTES, TimeUnit.MINUTES)
                }.build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    /**
     * «Actualizar ahora» without a network: one update once there is any. It takes the place of one that waited, which
     * may be hours from its next try.
     */
    suspend fun queueNow(
        context: Context,
        filterOn: Boolean,
    ) {
        val request =
            OneTimeWorkRequestBuilder<UpdateWorker>()
                .setConstraints(asking(NetworkType.CONNECTED, filterOn).build())
                .setInputData(workDataOf(ANY_NETWORK to true))
                .build()
        WorkManager.getInstance(context).enqueueUniqueWork(NOW, ExistingWorkPolicy.REPLACE, request).await()
    }

    /**
     * The filter was turned on or off: one that waits goes on waiting for what it must wait for now. One that runs is
     * begun again, since if it failed it would wait for what it did before.
     */
    suspend fun followFilter(
        context: Context,
        filterOn: Boolean,
    ) {
        val wanted = asking(NetworkType.CONNECTED, filterOn).build().requiredNetworkType
        val waiting =
            WorkManager
                .getInstance(context)
                .getWorkInfosForUniqueWorkFlow(NOW)
                .first()
                .filterNot { it.state.isFinished }
        if (waiting.any { it.constraints.requiredNetworkType != wanted }) queueNow(context, filterOn)
    }

    suspend fun dropQueued(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(NOW).await()
    }

    private fun asking(
        network: NetworkType,
        filterOn: Boolean,
    ) = Constraints.Builder().setRequiredNetworkType(if (filterOn) NetworkType.NOT_REQUIRED else network)
}
