// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/** Where the first full scan stands, read from the scan cursor ([firstScanOf]). */
enum class FirstScan {
    /** [ScanCursor.initialScanDoneMs] is set. */
    DONE,

    /** Not done and not paused (also when the cursor cannot be read): `FULL` goes on by itself. */
    PENDING,

    /** Not done, and the user paused it ([ScanCursor.firstScanPausedMs]): nothing resumes it by itself. */
    PAUSED,
}

/**
 * Schedules [AppScanWorker] (spec Plan 5a §11 bis). Only the `AppGraph` observer calls [enable] and [disable];
 * «Pausar», «Reanudar» and «Analizar ahora» go through `AppGraph.pauseAppScan()` and `AppGraph.resumeAppScan()` only.
 *
 * No constraint on any work (director decisions 4, M4): the periodic run is the only detector with the filter off.
 * The backoff is WorkManager's default (exponential from 30 s, at most 5 h) and there is no retry cap: `FULL` owns the
 * first pass, so it must finish, be paused or stay enqueued, never end in `Result.failure()`.
 */
object AppScanScheduler {
    const val PERIODIC_WORK = "apps-periodic"
    const val FULL_WORK = "apps-full"
    const val RECONCILE_WORK = "apps-reconcile"
    private const val PERIOD_MINUTES = 15L

    /**
     * The module is on: the periodic `CHANGES` run every 15 minutes ([ExistingPeriodicWorkPolicy.UPDATE], which keeps
     * its schedule), then by [firstScan]: [FirstScan.DONE] a `RECONCILE` now, replacing one already enqueued (apps that
     * changed while the module was off are found at once); [FirstScan.PENDING] the `FULL` run, one already enqueued or
     * running kept; [FirstScan.PAUSED] no one-time work.
     */
    fun enable(
        context: Context,
        firstScan: FirstScan,
    ) {
        val periodic =
            PeriodicWorkRequestBuilder<AppScanWorker>(PERIOD_MINUTES, TimeUnit.MINUTES)
                .setInputData(input(ScanMode.CHANGES))
                .build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(PERIODIC_WORK, ExistingPeriodicWorkPolicy.UPDATE, periodic)
        when (firstScan) {
            FirstScan.DONE -> enqueue(context, RECONCILE_WORK, ScanMode.RECONCILE, ExistingWorkPolicy.REPLACE)
            FirstScan.PENDING -> enqueue(context, FULL_WORK, ScanMode.FULL, ExistingWorkPolicy.KEEP)
            FirstScan.PAUSED -> safeLog("app scan: first scan paused, no FULL run enqueued")
        }
    }

    /** The module is off: no app scan work of any kind. A run in progress is cancelled (between apps). */
    fun disable(context: Context) {
        val work = WorkManager.getInstance(context)
        listOf(PERIODIC_WORK, FULL_WORK, RECONCILE_WORK).forEach(work::cancelUniqueWork)
    }

    /**
     * The user's `FULL` run («Reanudar», «Analizar ahora»; through [resumeAppScan] only): it always starts fresh
     * ([ExistingWorkPolicy.REPLACE]); a run waiting for its retry or running a pass is replaced, and the new one goes
     * on from the saved rows. A kept run may be one that is ending without the pass (cancelled, or skipping on a
     * pause), and the first pass would have no owner. A [cancelFull] called before this lands first: WorkManager runs
     * both on its one serial task executor, in call order.
     */
    suspend fun startFull(context: Context) {
        enqueue(context, FULL_WORK, ScanMode.FULL, ExistingWorkPolicy.REPLACE)
    }

    /** Cancels the `FULL` run (through [pauseAppScan] only); what it saved stays, and the next run goes on from it. */
    fun cancelFull(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(FULL_WORK)
    }

    /**
     * Whether a `FULL` run is RUNNING now, for the Apps tab («Pausar» only while it is). A run ENQUEUED for its retry
     * is not running.
     */
    fun fullRunning(context: Context): Flow<Boolean> =
        WorkManager
            .getInstance(context)
            .getWorkInfosForUniqueWorkFlow(FULL_WORK)
            .map { infos -> infos.any { it.state == WorkInfo.State.RUNNING } }
            .distinctUntilChanged()

    /** A `RECONCILE` run soon (on app open); one already pending or running is kept. */
    fun reconcileSoon(context: Context) {
        enqueue(context, RECONCILE_WORK, ScanMode.RECONCILE, ExistingWorkPolicy.KEEP)
    }

    private fun enqueue(
        context: Context,
        name: String,
        mode: ScanMode,
        policy: ExistingWorkPolicy,
    ) {
        val request = OneTimeWorkRequestBuilder<AppScanWorker>().setInputData(input(mode)).build()
        WorkManager.getInstance(context).enqueueUniqueWork(name, policy, request)
    }

    private fun input(mode: ScanMode) = workDataOf(AppScanWorker.KEY_MODE to mode.name)
}

/**
 * Follows `Settings.appScanEnabled` (the stored value: a read error is retried, never taken as "off"): [enable] with
 * where the first scan stands ([firstScanOf]), or [disable] and then the pause cleared (switching the module on again
 * starts the first pass). Each call is contained. A failure of the settings flow other than the stored value's own
 * retried read is logged and the flow is read again after a backoff (1 s doubling to 60 s), for ever; cancellation is
 * never retried. The value read again after a retry goes through `distinctUntilChanged` with the earlier ones, so the
 * same value calls neither [enable] nor [disable] again ([enable] with the first scan done replaces the `RECONCILE`
 * run: once a minute would be a loop of cancelled work); a change made while it waited is seen.
 */
@Suppress("TooGenericExceptionCaught") // A collector contains its exceptions (global constraints).
suspend fun followAppScanSetting(
    settings: Flow<Settings>,
    cursor: ScanCursorStore,
    enable: (FirstScan) -> Unit,
    disable: () -> Unit,
) {
    settings
        .map { it.appScanEnabled }
        .retryWithBackoff { safeLog("app scan: settings unreadable, read again after a backoff", it) }
        .distinctUntilChanged()
        .collect { on ->
            try {
                if (on) enable(firstScanOf(cursor)) else disable()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("app scan: scheduling failed", e)
            }
            if (!on) clearPause(cursor)
        }
}

/**
 * «Pausar» (through `AppGraph.pauseAppScan()` only): while the first scan is not done, the time of the pause is written
 * ([ScanCursor.firstScanPausedMs]), **then** the `FULL` work is cancelled ([cancelFull]). After the first scan nothing
 * is written: a pause that blocked the daily reconcile for ever would be a safety loss. False = the pause was not
 * written or the work not cancelled (logged); the work is cancelled all the same. Once started, the pair runs to the
 * end even if the caller is cancelled (a screen closed meanwhile): a stored pause never leaves the run going. Last,
 * [release] lets the isolated analyzer go at once (spec Plan 5b §5.11), whatever [cancelFull] did.
 */
@Suppress("TooGenericExceptionCaught") // A pause that fails is reported to the caller, never a crash.
suspend fun pauseAppScan(
    cursor: ScanCursorStore,
    clock: () -> Long,
    release: () -> Unit = {},
    cancelFull: () -> Unit,
): Boolean =
    withContext(NonCancellable) {
        var done = true
        try {
            cursor.update { if (it.initialScanDoneMs == null) it.copy(firstScanPausedMs = clock()) else it }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: pause not written", e)
            done = false
        }
        try {
            cancelFull()
        } catch (e: Exception) {
            safeLog("app scan: FULL work not cancelled", e)
            done = false
        }
        try {
            release()
        } catch (e: Exception) {
            safeLog("app scan: analyzer not released", e)
            done = false
        }
        done
    }

/**
 * «Reanudar» and «Analizar ahora» (through `AppGraph.resumeAppScan()` only): the pause is cleared, **then** the `FULL`
 * run is started ([startFull]): always a fresh one, replacing a running pass, which goes on from the saved rows (a
 * kept run may be one that is ending, and the first pass would have no owner). A pause that cannot be cleared starts
 * nothing (the run would skip itself). False = not started (logged). Like [pauseAppScan], the pair runs to the end
 * once started: a cleared pause never leaves the run unstarted.
 */
@Suppress("TooGenericExceptionCaught") // A resume that fails is reported to the caller, never a crash.
suspend fun resumeAppScan(
    cursor: ScanCursorStore,
    startFull: suspend () -> Unit,
): Boolean =
    withContext(NonCancellable) {
        try {
            cursor.update { it.copy(firstScanPausedMs = null) }
            startFull()
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: FULL run not started", e)
            false
        }
    }

/** Where the first scan stands; an unreadable cursor (IOException) is [FirstScan.PENDING]: a `FULL` run. */
@Suppress("TooGenericExceptionCaught") // An unreadable cursor must not stop the scheduling.
private suspend fun firstScanOf(cursor: ScanCursorStore): FirstScan =
    try {
        val stored = cursor.cursor.first()
        when {
            stored.initialScanDoneMs != null -> FirstScan.DONE
            stored.firstScanPausedMs != null -> FirstScan.PAUSED
            else -> FirstScan.PENDING
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        safeLog("app scan: scan cursor unreadable", e)
        FirstScan.PENDING
    }

@Suppress("TooGenericExceptionCaught") // The module is off: a pause that stays only delays the next first pass.
private suspend fun clearPause(cursor: ScanCursorStore) {
    try {
        cursor.update { if (it.firstScanPausedMs != null) it.copy(firstScanPausedMs = null) else it }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        safeLog("app scan: pause not cleared", e)
    }
}
