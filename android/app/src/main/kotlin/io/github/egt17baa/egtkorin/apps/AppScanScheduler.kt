// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.filter.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.util.concurrent.TimeUnit

/** Schedules [AppScanWorker] (spec Plan 5a §11 bis). Only the `AppGraph` observer calls [enable] and [disable]. */
object AppScanScheduler {
    const val PERIODIC_WORK = "apps-periodic"
    const val FULL_WORK = "apps-full"
    const val RECONCILE_WORK = "apps-reconcile"
    private const val PERIOD_MINUTES = 15L

    /**
     * The module is on: the periodic `CHANGES` run every 15 minutes ([ExistingPeriodicWorkPolicy.UPDATE], which keeps
     * its schedule), and one full pass now: the first `FULL` until [initialScanDone], a `RECONCILE` after it (apps
     * that changed while the module was off are found at once).
     */
    fun enable(
        context: Context,
        initialScanDone: Boolean,
    ) {
        val periodic =
            PeriodicWorkRequestBuilder<AppScanWorker>(PERIOD_MINUTES, TimeUnit.MINUTES)
                .setInputData(input(ScanMode.CHANGES))
                .build()
        WorkManager
            .getInstance(context)
            .enqueueUniquePeriodicWork(PERIODIC_WORK, ExistingPeriodicWorkPolicy.UPDATE, periodic)
        if (initialScanDone) reconcileSoon(context) else scanNow(context)
    }

    /** The module is off: no app scan work of any kind. A run in progress is cancelled (between apps). */
    fun disable(context: Context) {
        val work = WorkManager.getInstance(context)
        listOf(PERIODIC_WORK, FULL_WORK, RECONCILE_WORK).forEach(work::cancelUniqueWork)
    }

    /** «Analizar ahora» and «Reanudar»: a `FULL` run in the foreground; one already pending or running is kept. */
    fun scanNow(context: Context) {
        enqueue(context, FULL_WORK, ScanMode.FULL)
    }

    /** «Pausar»: cancels the `FULL` run; what it saved stays, and [scanNow] goes on from there. */
    fun pause(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(FULL_WORK)
    }

    /** A `RECONCILE` run soon (on app open); one already pending or running is kept. */
    fun reconcileSoon(context: Context) {
        enqueue(context, RECONCILE_WORK, ScanMode.RECONCILE)
    }

    private fun enqueue(
        context: Context,
        name: String,
        mode: ScanMode,
    ) {
        val request = OneTimeWorkRequestBuilder<AppScanWorker>().setInputData(input(mode)).build()
        WorkManager.getInstance(context).enqueueUniqueWork(name, ExistingWorkPolicy.KEEP, request)
    }

    private fun input(mode: ScanMode) = workDataOf(AppScanWorker.KEY_MODE to mode.name)
}

/**
 * Follows `Settings.appScanEnabled` (the stored value: a read error is retried, never taken as "off"): [enable] with
 * whether the first full scan is done, read from [cursor] (unreadable = not done), or [disable]. Each call is
 * contained; only cancellation ends the collection.
 */
@Suppress("TooGenericExceptionCaught") // A collector contains its exceptions (global constraints).
suspend fun followAppScanSetting(
    settings: Flow<Settings>,
    cursor: ScanCursorStore,
    enable: (initialScanDone: Boolean) -> Unit,
    disable: () -> Unit,
) {
    settings
        .map { it.appScanEnabled }
        .distinctUntilChanged()
        .catch { safeLog("app scan: settings unreadable, scheduling left as it is", it) }
        .collect { on ->
            try {
                if (on) enable(initialScanDone(cursor)) else disable()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("app scan: scheduling failed", e)
            }
        }
}

@Suppress("TooGenericExceptionCaught") // An unreadable cursor (IOException) counts as "not done": a FULL run.
private suspend fun initialScanDone(cursor: ScanCursorStore): Boolean =
    try {
        cursor.cursor.first().initialScanDoneMs != null
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        safeLog("app scan: scan cursor unreadable", e)
        false
    }
