// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.app.Notification
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.apps.AppScanScheduler
import io.github.egt17baa.egtkorin.apps.AppScanWorker
import io.github.egt17baa.egtkorin.filter.FilterState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.UUID

/**
 * The background replace of director decisions 6 §11 and §14 (I2; re-review of 27+28 N1), in the debug build only
 * (`src/debug/AndroidManifest.xml`; never in release or prueba). It lets CI drive the app scan from outside any
 * instrumentation: a test run in the app's process would be exempt from the background limits on foreground services
 * (the shell started it), and so could not show what the app does in a real background.
 *
 * The receiver is exported but protected by `android.permission.DUMP`, which the shell holds and no ordinary app can.
 * Two actions:
 * - [START] (the app on screen): the module on, the app scan's rows deleted (so the pass is long), «Analizar ahora»;
 * - [REPLACE] (the app in the back): «Analizar ahora» again, which replaces the running `FULL` work. The new work is
 *   followed from this process and one line is logged when it ends: `background_replace done first_running=<bool>
 *   filter_off=<bool> new_running=<bool> fg_notification=<bool> end=<states> sdk=<n>` (`fg_notification`: the id-3
 *   foreground notification posted after the replace; `end`: the new works not CANCELLED). The worker's own
 *   «foreground refused» warning, and the reason Android gives for allowing a foreground start
 *   (`dumpsys activity services`), are read by CI.
 */
class E2eAppScanReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val app = context.applicationContext
        val action = intent.action
        val pending = goAsync()
        scope.launch {
            try {
                when (action) {
                    START -> start(app)
                    REPLACE -> replace(app) { pending.finish() }
                    else -> Log.w(TAG, "e2e app scan receiver: unknown action $action")
                }
            } finally {
                if (action != REPLACE) pending.finish()
            }
        }
    }

    private suspend fun start(app: Context) {
        val graph = (app as EgtKorinApplication).graph
        graph.settings.update { it.copy(appScanEnabled = true) }
        val dao = graph.db.appScans()
        dao
            .all()
            .map { it.packageName }
            .chunked(DELETE_CHUNK)
            .forEach { dao.delete(it) }
        Log.i(TAG, "e2e background_replace start enqueued=${graph.resumeAppScan()}")
    }

    private suspend fun replace(
        app: Context,
        enqueued: () -> Unit,
    ) {
        val graph = (app as EgtKorinApplication).graph
        val work = WorkManager.getInstance(app)
        val before = full(work)
        val firstRunning = before.any { it.state == WorkInfo.State.RUNNING }
        val filterOff = graph.filterStatus.state.value == FilterState.Off
        val at = System.currentTimeMillis()
        val started =
            try {
                graph.resumeAppScan()
            } finally {
                enqueued()
            }
        Log.i(TAG, "e2e background_replace enqueued=$started first_running=$firstRunning")
        val earlier = before.map { it.id }.toSet()
        val newRunning = waitFor(RUNNING_TIMEOUT_MS) { mine(work, earlier).any { it.state == WorkInfo.State.RUNNING } }
        val notifications = checkNotNull(app.getSystemService(NotificationManager::class.java))
        val fg = newRunning && waitFor(NOTIFICATION_TIMEOUT_MS) { foregroundPostedSince(notifications, at) }
        waitFor(END_TIMEOUT_MS) {
            mine(work, earlier).let { all -> all.isNotEmpty() && all.all { it.state.isFinished } }
        }
        val end = mine(work, earlier).filter { it.state != WorkInfo.State.CANCELLED }.map { it.state }
        Log.i(
            TAG,
            "e2e background_replace done first_running=$firstRunning filter_off=$filterOff new_running=$newRunning " +
                "fg_notification=$fg end=${end.joinToString(",").ifEmpty { "none" }} sdk=${Build.VERSION.SDK_INT}",
        )
    }

    private fun full(work: WorkManager): List<WorkInfo> {
        val infos = work.getWorkInfosForUniqueWork(AppScanScheduler.FULL_WORK)
        return infos.get()
    }

    private fun mine(
        work: WorkManager,
        earlier: Set<UUID>,
    ): List<WorkInfo> = full(work).filter { it.id !in earlier }

    private fun foregroundPostedSince(
        notifications: NotificationManager,
        at: Long,
    ): Boolean =
        notifications.activeNotifications.any {
            it.id == AppScanWorker.NOTIFICATION_ID &&
                it.tag == null &&
                it.notification.flags and Notification.FLAG_FOREGROUND_SERVICE != 0 &&
                it.postTime >= at
        }

    private suspend fun waitFor(
        timeoutMs: Long,
        condition: () -> Boolean,
    ): Boolean {
        val until = SystemClock.elapsedRealtime() + timeoutMs
        while (SystemClock.elapsedRealtime() < until) {
            if (condition()) return true
            delay(POLL_MS)
        }
        return condition()
    }

    companion object {
        const val START = "io.github.egt17baa.egtkorin.e2e.APP_SCAN_START"
        const val REPLACE = "io.github.egt17baa.egtkorin.e2e.APP_SCAN_REPLACE"
        private const val TAG = "EgtKorinE2E"
        private const val DELETE_CHUNK = 500
        private const val POLL_MS = 100L
        private const val RUNNING_TIMEOUT_MS = 60_000L
        private const val NOTIFICATION_TIMEOUT_MS = 30_000L
        private const val END_TIMEOUT_MS = 15 * 60_000L
        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}
