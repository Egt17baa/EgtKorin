// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ServiceInfo
import androidx.work.CoroutineWorker
import androidx.work.ForegroundInfo
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AppIntents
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
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What a run of [FileScanWorker] does [S12]. */
enum class FileScanMode {
    /** The 15-minute check (spec §5.4): a recovery scan of the watched folders, scanned as one pass. */
    PERIODIC,

    /** The weekly full scan (spec §5.5): charging and idle, never in the foreground, silent when it finds nothing. */
    WEEKLY,

    /**
     * The full pass brought forward (charging and idle, as [WEEKLY]) while a stored result of
     * another analyzer version would back a positive; it does nothing once that is no longer so.
     */
    CATCH_UP,

    /** The large files that wait to be read inside ([LargeFileLane]): charging and idle. */
    LARGE,

    /** The same while only charging: it does something after three days without an idle window ([LargeFileTurns]). */
    LARGE_CHARGING,

    /** «Mirar ahora»: the large file that the person asked for ([LargeFileLook]), in the foreground, cancellable. */
    LOOK,

    /** «Análisis completo» (spec §5.5): the user's full scan, in the foreground with its progress, cancellable. */
    MANUAL,
}

/**
 * What one worker run uses: the modes' logic ([run], true when the run finished), the files the full scan went
 * through ([progress]) and the way into the foreground (also the way its notification is updated), at most once per
 * [notificationIntervalMs].
 */
class FileScanRun(
    val run: suspend (FileScanMode) -> Boolean,
    val progress: Flow<Int> = emptyFlow(),
    val foreground: suspend CoroutineWorker.(ForegroundInfo) -> Unit = { setForeground(it) },
    val notificationIntervalMs: Long = 1_000,
    /** The work was cancelled, and not stopped by Android. */
    val cancelled: () -> Unit = {},
)

/**
 * One run of the file scan in the mode of its input data ([KEY_MODE]). A run that did not finish asks to run again
 * ([Result.retry]); a stopped worker lets the cancellation through (the full scan goes on from its cursor next time);
 * work without a known mode fails.
 *
 * Only what the person asks for goes to the foreground (type `specialUse`, low importance): [FileScanMode.MANUAL]
 * ([NOTIFICATION_ID], channel [CHANNEL] «Análisis completo de archivos») and [FileScanMode.LOOK]
 * ([LOOK_NOTIFICATION_ID], channel [LOOK_CHANNEL] «Archivos grandes»): a count of the files gone through, never a
 * name, and «Cancelar», which cancels the work through WorkManager. If Android refuses the foreground, that is logged
 * and the scan goes on without
 * a notification, as the app scan does. The weekly scan never enters the foreground and posts nothing itself: only what
 * it finds is alerted, by the file queue. The full scans publish their count with [setProgress] ([KEY_EXAMINED]).
 */
class FileScanWorker internal constructor(
    context: Context,
    params: WorkerParameters,
    private val scan: (FileScanMode) -> FileScanRun,
) : CoroutineWorker(context, params) {
    constructor(context: Context, params: WorkerParameters) : this(context, params, { mode -> graphRun(context, mode) })

    @Suppress("TooGenericExceptionCaught") // A run that cannot even start is retried, never a crash.
    override suspend fun doWork(): Result {
        val mode = FileScanMode.entries.firstOrNull { it.name == inputData.getString(KEY_MODE) }
        if (mode == null) {
            safeLog("file scan: work without a known mode")
            return Result.failure()
        }
        var begun: FileScanRun? = null
        return try {
            val run = scan(mode).also { begun = it }
            val said = Said.of(mode)
            val inForeground = said != null && enterForeground(run, said)
            val done =
                coroutineScope {
                    val reporting = launch { run.progress.collect { report(it) } }
                    val notifying = if (inForeground) launch { notifyProgress(run, checkNotNull(said)) } else null
                    try {
                        run.run(mode)
                    } finally {
                        reporting.cancel()
                        // An update in flight finishes before the work ends (WorkManager wants setForeground done).
                        withContext(NonCancellable) { notifying?.cancelAndJoin() }
                    }
                }
            if (done) Result.success() else Result.retry()
        } catch (e: CancellationException) {
            if (stopReason == WorkInfo.STOP_REASON_CANCELLED_BY_APP) begun?.cancelled?.invoke()
            throw e
        } catch (e: Exception) {
            safeLog("file scan: $mode work failed", e)
            Result.retry()
        }
    }

    /** True = in the foreground; false = refused (logged), and the scan runs without a notification. */
    @Suppress("TooGenericExceptionCaught") // Android may refuse the foreground: the scan runs all the same.
    private suspend fun enterForeground(
        run: FileScanRun,
        said: Said,
    ): Boolean =
        try {
            run.foreground(this, foregroundInfo(applicationContext, said, examined = 0))
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: foreground refused, scanning without a notification", e)
            false
        }

    /** The notification follows the count: the latest value, at most once per interval, until an update fails. */
    private suspend fun notifyProgress(
        run: FileScanRun,
        said: Said,
    ) {
        run.progress
            .conflate()
            .takeWhile { examined ->
                val updated = updateNotification(run, said, examined)
                if (updated) delay(run.notificationIntervalMs)
                updated
            }.collect()
    }

    @Suppress("TooGenericExceptionCaught") // The notification is only for the screen: the scan goes on without it.
    private suspend fun updateNotification(
        run: FileScanRun,
        said: Said,
        examined: Int,
    ): Boolean =
        try {
            val info = foregroundInfo(applicationContext, said, examined)
            withContext(NonCancellable) { run.foreground(this@FileScanWorker, info) }
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: notification not updated, no further updates in this run", e)
            false
        }

    @Suppress("TooGenericExceptionCaught") // Progress is only for the screen: a failure to publish it is logged.
    private suspend fun report(examined: Int) {
        try {
            setProgress(workDataOf(KEY_EXAMINED to examined))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file scan: progress not published", e)
        }
    }

    /** What the notification of a mode says. */
    private class Said(
        val id: Int,
        val channel: String,
        val channelName: Int,
        val title: Int,
        val progress: Int,
        /** Whether none examined yet is said too. */
        val none: Boolean,
    ) {
        companion object {
            fun of(mode: FileScanMode): Said? =
                when (mode) {
                    FileScanMode.MANUAL -> {
                        Said(
                            NOTIFICATION_ID,
                            CHANNEL,
                            R.string.files_full_channel_name,
                            R.string.files_full_progress_title,
                            R.plurals.files_full_progress_text,
                            none = true,
                        )
                    }

                    FileScanMode.LOOK -> {
                        Said(
                            LOOK_NOTIFICATION_ID,
                            LOOK_CHANNEL,
                            R.string.files_large_channel_name,
                            R.string.files_large_progress_title,
                            R.plurals.files_large_progress_text,
                            none = false,
                        )
                    }

                    else -> {
                        null
                    }
                }
        }
    }

    /** The notification: a count and an indeterminate bar (the total is not known), and «Cancelar». */
    private fun foregroundInfo(
        context: Context,
        said: Said,
        examined: Int,
    ): ForegroundInfo {
        val manager = context.getSystemService(NotificationManager::class.java)
        val name = context.getString(said.channelName)
        manager?.createNotificationChannel(NotificationChannel(said.channel, name, NotificationManager.IMPORTANCE_LOW))
        val cancel = WorkManager.getInstance(context).createCancelPendingIntent(id)
        val count = context.resources.getQuantityString(said.progress, examined, examined)
        val done = count.takeIf { examined > 0 || said.none }
        val notification =
            Notification
                .Builder(context, said.channel)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(context.getString(said.title))
                .setContentText(done)
                .setProgress(0, 0, true)
                .setCategory(Notification.CATEGORY_PROGRESS)
                .setOnlyAlertOnce(true)
                // The same record as every plain tap (CRY-019).
                .setContentIntent(AppIntents.openApp(context))
                .addAction(
                    Notification.Action
                        .Builder(null, context.getString(R.string.files_full_cancel), cancel)
                        .build(),
                ).setOngoing(true)
                .setShowWhen(false)
                .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
                .build()
        return ForegroundInfo(said.id, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
    }

    companion object {
        const val KEY_MODE = "mode"
        const val KEY_EXAMINED = "examined"

        /** Free: the filter 1 and 2, the app scan 3, the alerts 0x1000-0x210001, the watch 0x220000. */
        const val NOTIFICATION_ID = 0x230000
        const val CHANNEL = "file_full_scan"

        /** Both may be there at once. */
        const val LOOK_NOTIFICATION_ID = 0x230001
        const val LOOK_CHANNEL = "file_large"

        internal fun graphRun(
            context: Context,
            mode: FileScanMode,
        ): FileScanRun {
            val graph = (context.applicationContext as EgtKorinApplication).graph
            return when (mode) {
                FileScanMode.PERIODIC -> {
                    FileScanRun({
                        graph.filter.resumeIfWanted(ResumeCause.CHECK)
                        graph.periodicFileCheck()
                    })
                }

                FileScanMode.WEEKLY -> {
                    FileScanRun({ graph.fullFileScan(FullScanKind.WEEKLY) }, graph.fullScan.examined)
                }

                FileScanMode.MANUAL -> {
                    FileScanRun({ graph.fullFileScan(FullScanKind.MANUAL) }, graph.fullScan.examined)
                }

                FileScanMode.CATCH_UP -> {
                    FileScanRun({ graph.catchUpFileScan() }, graph.fullScan.examined)
                }

                FileScanMode.LARGE -> {
                    FileScanRun({ graph.largeFiles(idle = true) })
                }

                FileScanMode.LARGE_CHARGING -> {
                    FileScanRun({ graph.largeFiles(idle = false) })
                }

                FileScanMode.LOOK -> {
                    graph.largeLookRun()
                }
            }
        }
    }
}

/**
 * The 15-minute check [S12] (spec Plan 5b §5.4): «Acceso a todos los archivos» is read first ([checkAccess]); then a
 * recovery scan ([recovery]) lists the watched folders, and what it finds new or changed is scanned at once as one pass
 * ([scan], cause [ScanCause.PERIODIC]), inside the worker, so the run ends when its files are done. Without access
 * nothing is read. True when the pass ran to its end (a pass stopped for the analyzer's deaths is not, nor one whose
 * recovery could not list a folder, nor one the queue could not run at all: retried).
 */
class PeriodicFileCheck(
    private val checkAccess: () -> Boolean,
    private val recovery: (FileOffers) -> RecoveryScan,
    /** Records that the check ran to its end (audit C-4): only then, never for a run without access or stopped. */
    private val ran: suspend () -> Unit = {},
    private val scan: suspend (Collection<String>, ScanCause) -> PassResult,
) {
    suspend fun run(): Boolean {
        if (!checkAccess()) return true
        val paths = LinkedHashSet<String>()
        val listed = recovery { path -> paths.add(path) || true }.run()
        // A recovery that could not list a folder read less than the watched folders (review I-3): what it found is
        // scanned, but the check did not run to its end, so it is not recorded and is retried.
        // Review I-1 of lane 2: a pass the queue could not run (the access unreadable, or the module off, at that
        // moment) scanned nothing: not recorded, and retried, so its recovery offers the files again.
        val pass = scan(paths, ScanCause.PERIODIC)
        val done = pass.ran && !pass.stoppedForCrashes && listed.unread == 0
        if (done) ran()
        return done
    }
}
