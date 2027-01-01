// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import java.util.concurrent.TimeUnit

/**
 * Schedules [FileScanWorker] (spec Plan 5b §5.4, §5.5). Only the [WatchCoordinator] (through `AppGraph`) calls
 * [enablePeriodic], [enableWeekly], [enableLarge] and [disable]: while the file module is on with access,
 * `files-periodic` runs every 15 minutes (Android's minimum, as `apps-periodic`) without constraints, whoever watches
 * in real time (the safety net), and `files-weekly` once a week, only while charging and idle. «Análisis completo» is [scanNow]; [cancelFull]
 * cancels it.
 */
@Suppress("TooManyFunctions") // One function per work and per way it changes, by name.
object FileScanScheduler {
    const val PERIODIC_WORK = "files-periodic"
    const val WEEKLY_WORK = "files-weekly"
    const val FULL_WORK = "files-full"
    const val CATCH_UP_WORK = "files-catch-up"
    const val LARGE_WORK = "files-large"
    const val LARGE_CHARGING_WORK = "files-large-charging"
    const val LOOK_WORK = "files-look"
    private const val HOUR_MINUTES = 60L
    private const val PERIOD_MINUTES = 15L
    private const val WEEK_DAYS = 7L

    /** `files-periodic`, mode [FileScanMode.PERIODIC]; [ExistingPeriodicWorkPolicy.UPDATE] keeps its schedule. */
    fun enablePeriodic(context: Context) = enqueuePeriodic(context, ExistingPeriodicWorkPolicy.UPDATE)

    private fun enqueuePeriodic(
        context: Context,
        policy: ExistingPeriodicWorkPolicy,
    ) {
        val periodic =
            PeriodicWorkRequestBuilder<FileScanWorker>(PERIOD_MINUTES, TimeUnit.MINUTES)
                .setInputData(input(FileScanMode.PERIODIC))
                .build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(PERIODIC_WORK, policy, periodic)
    }

    /**
     * `files-weekly`, mode [FileScanMode.WEEKLY], every 7 days, only while charging and idle (the screen off and the
     * phone unused for a while: Android decides when). WorkManager stops it when either ends and runs it again when
     * both hold; it goes on from its cursor. One already enqueued is kept ([ExistingPeriodicWorkPolicy.KEEP]).
     */
    fun enableWeekly(context: Context) = enqueueWeekly(context, ExistingPeriodicWorkPolicy.KEEP)

    private fun enqueueWeekly(
        context: Context,
        policy: ExistingPeriodicWorkPolicy,
    ) {
        val constraints =
            Constraints
                .Builder()
                .setRequiresCharging(true)
                .setRequiresDeviceIdle(true)
                .build()
        val weekly =
            PeriodicWorkRequestBuilder<FileScanWorker>(WEEK_DAYS, TimeUnit.DAYS)
                .setConstraints(constraints)
                .setInputData(input(FileScanMode.WEEKLY))
                .build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(WEEKLY_WORK, policy, weekly)
    }

    /**
     * The large files that wait to be read inside: `files-large`, every 15 minutes while charging and idle, and
     * `files-large-charging`, every hour while charging, which only acts after three days without an idle window
     * ([LargeFileTurns]). Android stops either when its conditions end; the file goes on from its page.
     */
    fun enableLarge(context: Context) = enqueueLarge(context, ExistingPeriodicWorkPolicy.KEEP)

    private fun enqueueLarge(
        context: Context,
        policy: ExistingPeriodicWorkPolicy,
    ) {
        fun every(
            minutes: Long,
            mode: FileScanMode,
            idle: Boolean,
        ) = PeriodicWorkRequestBuilder<FileScanWorker>(minutes, TimeUnit.MINUTES)
            .setConstraints(
                Constraints
                    .Builder()
                    .setRequiresCharging(true)
                    .setRequiresDeviceIdle(idle)
                    .build(),
            ).setInputData(input(mode))
            .build()
        val work = WorkManager.getInstance(context)
        work.enqueueUniquePeriodicWork(LARGE_WORK, policy, every(PERIOD_MINUTES, FileScanMode.LARGE, idle = true))
        val charging = every(HOUR_MINUTES, FileScanMode.LARGE_CHARGING, idle = false)
        work.enqueueUniquePeriodicWork(LARGE_CHARGING_WORK, policy, charging)
    }

    /**
     * The periodic works enqueued again with a new schedule ([ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE], audit
     * K-1): after the clock was set back, a schedule computed from the old wall clock may lie a year ahead. A weekly
     * pass that was running goes on from its cursor.
     */
    fun reschedule(context: Context) {
        enqueuePeriodic(context, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE)
        enqueueWeekly(context, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE)
        enqueueLarge(context, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE)
    }

    /**
     * `files-catch-up`, mode [FileScanMode.CATCH_UP], once, at the next window where the phone is
     * charging and idle (as the weekly pass). One already enqueued is kept.
     */
    fun catchUp(context: Context) {
        val constraints =
            Constraints
                .Builder()
                .setRequiresCharging(true)
                .setRequiresDeviceIdle(true)
                .build()
        val request =
            OneTimeWorkRequestBuilder<FileScanWorker>()
                .setConstraints(constraints)
                .setInputData(input(FileScanMode.CATCH_UP))
                .build()
        WorkManager.getInstance(context).enqueueUniqueWork(CATCH_UP_WORK, ExistingWorkPolicy.KEEP, request)
    }

    /** «Análisis completo»: `files-full`, mode [FileScanMode.MANUAL], now, in the foreground; one running is kept. */
    fun scanNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<FileScanWorker>().setInputData(input(FileScanMode.MANUAL)).build()
        WorkManager.getInstance(context).enqueueUniqueWork(FULL_WORK, ExistingWorkPolicy.KEEP, request)
    }

    /** Cancels «Análisis completo» (between files); the pass goes on from its cursor in the next full scan. */
    fun cancelFull(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(FULL_WORK)
    }

    /** «Mirar ahora»: `files-look`, mode [FileScanMode.LOOK], now, in the foreground; it takes the place of another. */
    fun look(context: Context) {
        val request = OneTimeWorkRequestBuilder<FileScanWorker>().setInputData(input(FileScanMode.LOOK)).build()
        WorkManager.getInstance(context).enqueueUniqueWork(LOOK_WORK, ExistingWorkPolicy.REPLACE, request)
    }

    /** Cancels «Mirar ahora» at once; the file goes on from where it was left, in its turn. */
    fun cancelLook(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(LOOK_WORK)
    }

    /** Whether «Análisis completo» (`files-full`) is RUNNING now, for the Files tab («Cancelar» only then). */
    fun fullRunning(context: Context): Flow<Boolean> =
        WorkManager
            .getInstance(context)
            .getWorkInfosForUniqueWorkFlow(FULL_WORK)
            .map { infos -> infos.any { it.state == WorkInfo.State.RUNNING } }
            .distinctUntilChanged()

    /**
     * The module is off or has no access: no file scan work but «Mirar ahora», which may be of a picked file; of a
     * stored one, the queue lets it read no more. A run in progress is cancelled
     * (between files).
     */
    fun disable(context: Context) {
        val work = WorkManager.getInstance(context)
        listOf(PERIODIC_WORK, WEEKLY_WORK, FULL_WORK, CATCH_UP_WORK, LARGE_WORK, LARGE_CHARGING_WORK)
            .forEach(work::cancelUniqueWork)
    }

    private fun input(mode: FileScanMode) = workDataOf(FileScanWorker.KEY_MODE to mode.name)
}
