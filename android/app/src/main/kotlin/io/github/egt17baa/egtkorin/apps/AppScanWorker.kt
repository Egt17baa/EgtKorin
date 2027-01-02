// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ServiceInfo
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.filter.ResumeCause
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * What one worker run uses: the modes' logic, the queue's progress and the way into the foreground (also the way the
 * foreground notification is updated). [notificationIntervalMs]: at most one notification update per interval.
 */
class AppScanRun(
    val run: suspend (ScanMode) -> Boolean,
    val progress: Flow<ScanProgress>,
    val foreground: suspend CoroutineWorker.(ForegroundInfo) -> Unit = { setForeground(it) },
    val notificationIntervalMs: Long = 1_000,
)

/**
 * One run of the app scan in the mode of its input data ([KEY_MODE]); the logic is [ScanModeRunner]'s. `FULL` asks to
 * run in the foreground first (type `specialUse`, notification id 3, channel «Análisis de apps», low importance); if
 * Android refuses (`ForegroundServiceStartNotAllowedException` and the like), that is logged and the scan goes on.
 * A run that did not finish asks to run again ([Result.retry]), and the next one skips what is done. A stopped worker
 * lets the cancellation through. The queue's progress is published with [setProgress] ([KEY_DONE], [KEY_TOTAL]) and,
 * in the foreground, in the notification (a count and a bar, never an app name), through the same foreground call:
 * at most once per [AppScanRun.notificationIntervalMs], the latest value winning. A refused foreground gets no update;
 * an update that fails is logged once and ends the updates of that run. The scan goes on in both cases.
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
            val inForeground = mode == ScanMode.FULL && enterForeground(run)
            if (inForeground) TestHooks.trace("app scan: foreground entered work=$id")
            if (mode == ScanMode.FULL) holdForTests()
            val done =
                coroutineScope {
                    val reporting = launch { run.progress.collect { report(it) } }
                    val notifying = if (inForeground) launch { notifyProgress(run) } else null
                    try {
                        run.run(mode)
                    } finally {
                        reporting.cancel()
                        // An update in flight finishes before the work ends (WorkManager wants setForeground done
                        // first); the join runs even while doWork is cancelled, whose cancellation is rethrown after.
                        withContext(NonCancellable) { notifying?.cancelAndJoin() }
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

    /**
     * The debug build's emulator test of the background replace (re-review 27+28 N7)
     * holds a `FULL` run here, after its foreground call and before it scans, while the flag [HOLD_FLAG] is armed, so
     * that there is always a running scan to replace; at most [HOLD_MAX_MS]. Release and prueba: the flag is never
     * armed, so this returns at once.
     */
    private suspend fun holdForTests() {
        var held = 0L
        while (held < HOLD_MAX_MS && TestHooks.flag(HOLD_FLAG)) {
            delay(HOLD_POLL_MS)
            held += HOLD_POLL_MS
        }
    }

    /** True = in the foreground; false = refused (logged), and the scan runs in the background. */
    @Suppress("TooGenericExceptionCaught") // Android may refuse the foreground: the scan runs all the same.
    private suspend fun enterForeground(run: AppScanRun): Boolean =
        try {
            run.foreground(this, foregroundInfo(applicationContext, progress = null))
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: foreground refused, scanning in the background", e)
            false
        }

    /** The notification follows the progress: the latest value, at most once per interval, until an update fails. */
    private suspend fun notifyProgress(run: AppScanRun) {
        run.progress
            .conflate()
            .takeWhile { progress ->
                updateNotification(run, progress).also { updated -> if (updated) delay(run.notificationIntervalMs) }
            }.collect()
    }

    @Suppress("TooGenericExceptionCaught") // The notification is only for the screen: the scan goes on without it.
    private suspend fun updateNotification(
        run: AppScanRun,
        progress: ScanProgress,
    ): Boolean =
        try {
            // Not cancellable once started: only the wait between updates is.
            val info = foregroundInfo(applicationContext, progress)
            withContext(NonCancellable) { run.foreground(this@AppScanWorker, info) }
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: notification not updated, no further updates in this run", e)
            false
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

        /** [holdForTests]'s flag (`filesDir/test-hooks/app-scan-hold`, debug build only). */
        const val HOLD_FLAG = "app-scan-hold"
        private const val HOLD_POLL_MS = 100L
        private const val HOLD_MAX_MS = 10 * 60_000L
        const val CHANNEL = "app_scan"

        internal fun graphRun(context: Context): AppScanRun {
            val graph = (context.applicationContext as EgtKorinApplication).graph
            val runner =
                ScanModeRunner(graph.appScanner, graph.scanCursor, graph.installedApps, System::currentTimeMillis)
            // One run is one alert batch: the alerts of a run share their sound, whatever they are for.
            return AppScanRun({ mode ->
                // This module's 15-minute check.
                if (mode == ScanMode.CHANGES) graph.filter.resumeIfWanted(ResumeCause.CHECK)
                graph.appAlerts.batch { runner.run(mode) }
            }, graph.appScanner.progress)
        }

        /**
         * The `FULL` run's foreground notification: a count and a bar while [progress] runs with a known total, an
         * indeterminate bar otherwise. Never an app name ([ScanProgress.current] is not used): the lock screen may
         * show it whole.
         */
        private fun foregroundInfo(
            context: Context,
            progress: ScanProgress?,
        ): ForegroundInfo {
            val manager = context.getSystemService(NotificationManager::class.java)
            val name = context.getString(R.string.apps_scan_channel)
            manager?.createNotificationChannel(NotificationChannel(CHANNEL, name, NotificationManager.IMPORTANCE_LOW))
            // The same record as every plain tap (CRY-019): its flags keep a single MainActivity.
            val open = AppIntents.openApp(context)
            val counting = progress != null && progress.running && progress.total > 0
            val total = if (counting) progress.total else 0
            val done = if (counting) progress.done.coerceIn(0, total) else 0
            val text =
                if (counting) {
                    context.getString(R.string.apps_scan_progress, done, total)
                } else {
                    context.getString(R.string.apps_scan_running)
                }
            val notification =
                Notification
                    .Builder(context, CHANNEL)
                    .setSmallIcon(R.drawable.ic_notification)
                    .setContentTitle(context.getString(R.string.app_name))
                    .setContentText(text)
                    .setProgress(total, done, !counting)
                    .setCategory(Notification.CATEGORY_PROGRESS)
                    .setOnlyAlertOnce(true)
                    .setContentIntent(open)
                    .setOngoing(true)
                    .setShowWhen(false)
                    // Shown at once: Android 12+ otherwise defers a foreground service's notification by about 10 s,
                    // and a scan that ends sooner would never show it at all.
                    .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
                    .build()
            return ForegroundInfo(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        }
    }
}
