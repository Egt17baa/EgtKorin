// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.data.purgeExpired
import java.util.concurrent.TimeUnit

/** Runs one [ListsUpdater.runOnce] of the app's single updater. */
class UpdateWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val graph = (applicationContext as EgtKorinApplication).graph
        // Filter on or off. Not the only one that cleans: this work waits for its network, BlockLogWorker for nothing.
        graph.db.blockEvents().purgeExpired(System.currentTimeMillis())
        return when (val result = graph.listsUpdater.runOnce()) {
            UpdateResult.UpToDate, is UpdateResult.Updated -> Result.success()

            // Transient: WorkManager retries with backoff. Anything else waits for the next period.
            is UpdateResult.Failed -> if (result.reason.transient) Result.retry() else Result.failure()
        }
    }
}

/** Schedules [UpdateWorker] (spec §6.2). */
object UpdateScheduler {
    private const val PERIODIC = "lists-update"
    private const val NOW = "lists-update-now"
    private const val PERIOD_HOURS = 24L

    /**
     * The single periodic update, every 24 h, with the battery not low and on an unmetered network
     * (Wi-Fi) if [onlyUnmetered], else on any connected network. Re-scheduling replaces the
     * constraints of the existing work ([ExistingPeriodicWorkPolicy.UPDATE]) without resetting it.
     */
    fun schedule(
        context: Context,
        onlyUnmetered: Boolean,
    ) {
        val constraints =
            Constraints
                .Builder()
                .setRequiredNetworkType(if (onlyUnmetered) NetworkType.UNMETERED else NetworkType.CONNECTED)
                .setRequiresBatteryNotLow(true)
                .build()
        val request =
            PeriodicWorkRequestBuilder<UpdateWorker>(PERIOD_HOURS, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    /** «Actualizar ahora»: one update as soon as any network is connected; a pending one is kept. */
    fun runNow(context: Context) {
        val constraints = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
        val request = OneTimeWorkRequestBuilder<UpdateWorker>().setConstraints(constraints).build()
        WorkManager.getInstance(context).enqueueUniqueWork(NOW, ExistingWorkPolicy.KEEP, request)
    }
}
