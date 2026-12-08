// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch

/** What one worker run uses: the modes' logic, the queue's progress and the way into the foreground. */
class AppScanRun(
    val run: suspend (ScanMode) -> Boolean,
    val progress: Flow<ScanProgress>,
    val foreground: suspend CoroutineWorker.(ForegroundInfo) -> Unit = { setForeground(it) },
)

/**
 * One run of the app scan in the mode of its input data ([KEY_MODE]); the logic is [ScanModeRunner]'s. `FULL` asks to
 * run in the foreground first (type `specialUse`, notification id 3, channel «Análisis de apps», low importance); if
 * Android refuses (`ForegroundServiceStartNotAllowedException` and the like), that is logged and the scan goes on.
 * A run that did not finish asks to run again ([Result.retry]), and the next one skips what is done. A stopped worker
 * lets the cancellation through. The queue's progress is published with [setProgress] ([KEY_DONE], [KEY_TOTAL]).
 */
class AppScanWorker internal constructor(
    context: Context,
    params: WorkerParameters,
    private val scan: () -> AppScanRun,
) : CoroutineWorker(context, params) {
    constructor(context: Context, params: WorkerParameters) : this(context, params, { graphRun(context) })

    @Suppress("TooGenericExceptionCaught") // A run that cannot even start is retried, never a crash.
    override suspend fun doWork(): Result {
        val mode = ScanMode.entries.firstOrNull { it.name == inputData.getString(KEY_MODE) }
        if (mode == null) {
            safeLog("app scan: work without a known mode")
            return Result.failure()
        }
        return try {
            val run = scan()
            if (mode == ScanMode.FULL) enterForeground(run)
            val done =
                coroutineScope {
                    val reporting = launch { run.progress.collect { report(it) } }
                    try {
                        run.run(mode)
                    } finally {
                        reporting.cancel()
                    }
                }
            if (done) Result.success() else Result.retry()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: $mode work failed", e)
            Result.retry()
        }
    }

    @Suppress("TooGenericExceptionCaught") // Android may refuse the foreground: the scan runs all the same.
    private suspend fun enterForeground(run: AppScanRun) {
        try {
            run.foreground(this, foregroundInfo(applicationContext))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: foreground refused, scanning in the background", e)
        }
    }

    @Suppress("TooGenericExceptionCaught") // Progress is only for the screen: a failure to publish it is logged.
    private suspend fun report(progress: ScanProgress) {
        try {
            setProgress(workDataOf(KEY_DONE to progress.done, KEY_TOTAL to progress.total))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: progress not published", e)
        }
    }

    companion object {
        const val KEY_MODE = "mode"
        const val KEY_DONE = "done"
        const val KEY_TOTAL = "total"

        /** Free: the filter uses 1 and 2, its danger alerts 0x1000 and up. */
        const val NOTIFICATION_ID = 3
        const val CHANNEL = "app_scan"

        private fun graphRun(context: Context): AppScanRun {
            val graph = (context.applicationContext as EgtKorinApplication).graph
            val runner =
                ScanModeRunner(graph.appScanner, graph.scanCursor, graph.installedApps, System::currentTimeMillis)
            return AppScanRun(runner::run, graph.appScanner.progress)
        }

        /** The `FULL` run's foreground notification: no app name in it, so the lock screen may show it whole. */
        private fun foregroundInfo(context: Context): ForegroundInfo {
            val manager = context.getSystemService(NotificationManager::class.java)
            val name = context.getString(R.string.apps_scan_channel)
            manager?.createNotificationChannel(NotificationChannel(CHANNEL, name, NotificationManager.IMPORTANCE_LOW))
            val app = Intent(context, MainActivity::class.java)
            val open = PendingIntent.getActivity(context, 0, app, PendingIntent.FLAG_IMMUTABLE)
            val notification =
                Notification
                    .Builder(context, CHANNEL)
                    .setSmallIcon(R.drawable.ic_notification)
                    .setContentTitle(context.getString(R.string.app_name))
                    .setContentText(context.getString(R.string.apps_scan_running))
                    .setContentIntent(open)
                    .setOngoing(true)
                    .setShowWhen(false)
                    .build()
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ForegroundInfo(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                ForegroundInfo(NOTIFICATION_ID, notification)
            }
        }
    }
}
