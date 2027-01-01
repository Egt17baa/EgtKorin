// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.EgtKorinApplication
import java.util.concurrent.TimeUnit

/** Deletes what is past its 7 days in the block log ([purgeExpired]), and nothing else. */
class BlockLogWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val events = (applicationContext as EgtKorinApplication).graph.db.blockEvents()
        return if (events.purgeExpired(System.currentTimeMillis()) == null) Result.retry() else Result.success()
    }
}

/** Schedules [BlockLogWorker]. */
object BlockLogScheduler {
    const val PERIODIC = "block-log-clean"
    private const val PERIOD_HOURS = 24L

    /**
     * Once a day, with no condition of network, battery, charge or use: the 7 days are for everybody, also for who has
     * the filter off and no Wi-Fi, for whom the list update, that cleans too, may not run for weeks. There is one
     * work, and scheduling it again gives it what is asked here without beginning its day again.
     */
    fun schedule(context: Context) {
        val request = PeriodicWorkRequestBuilder<BlockLogWorker>(PERIOD_HOURS, TimeUnit.HOURS).build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request)
    }
}
