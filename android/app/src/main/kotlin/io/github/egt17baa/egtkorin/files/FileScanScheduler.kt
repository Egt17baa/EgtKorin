// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import java.util.concurrent.TimeUnit

/**
 * Schedules [FileScanWorker] (spec Plan 5b §5.4, §5.5). Only the [WatchCoordinator] calls [enablePeriodic] and
 * [disable]: `files-periodic` runs whenever the file module is on with access, whoever watches in real time (the safety
 * net), every 15 minutes (Android's minimum, as `apps-periodic`) and without constraints. Task 20 adds the weekly and
 * the manual full scans.
 */
object FileScanScheduler {
    const val PERIODIC_WORK = "files-periodic"
    private const val PERIOD_MINUTES = 15L

    /** `files-periodic`, mode [FileScanMode.PERIODIC]; [ExistingPeriodicWorkPolicy.UPDATE] keeps its schedule. */
    fun enablePeriodic(context: Context) {
        val periodic =
            PeriodicWorkRequestBuilder<FileScanWorker>(PERIOD_MINUTES, TimeUnit.MINUTES)
                .setInputData(workDataOf(FileScanWorker.KEY_MODE to FileScanMode.PERIODIC.name))
                .build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(PERIODIC_WORK, ExistingPeriodicWorkPolicy.UPDATE, periodic)
    }

    /** The module is off or has no access: no file scan work. A run in progress is cancelled (between files). */
    fun disable(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(PERIODIC_WORK)
    }
}
