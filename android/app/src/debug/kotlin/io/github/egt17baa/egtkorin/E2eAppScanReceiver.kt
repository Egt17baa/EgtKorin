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
import java.io.File
import java.util.UUID

/**
 * The background replace (I2; re-reviews of 27+28 N1, N6, N7), in the debug build
 * only (`src/debug/AndroidManifest.xml`; never in release or prueba). It lets CI drive the app scan from outside any
 * instrumentation: a test run in the app's process would be exempt from the background limits on foreground services
 * (the shell started it), and so could not show what the app does in a real background.
 *
 * The receiver is exported but protected by `android.permission.DUMP`, which the shell holds and no ordinary app can.
 * Four actions:
 * - [START] (the app on screen): the hold flag armed (`AppScanWorker.HOLD_FLAG`: the `FULL` run waits, in the
 *   foreground, before it scans, so there is always a running scan to replace), the module on, the app scan's rows
 *   deleted, «Analizar ahora»;
 * - [REPLACE] (the app in the back): whether a `FULL` work is RUNNING, the hold released, «Analizar ahora» again, which
 *   replaces it. The new work is followed from this process: once it is RUNNING and its worker traced that its
 *   `setForeground` returned (`app scan: foreground entered work=<its id>`, [TestHooks.traced]: `handover`), the
 *   foreground notification (id 3, `FLAG_FOREGROUND_SERVICE`) is sampled every [SAMPLE_MS] until the work ends.
 *   REPLACE deletes the old WorkSpec, so whether the old work has finished cannot be read; the old worker may still be
 *   stopping when sampling starts, and as both use id 3 the first samples may show its notification as well as the
 *   new one. What follows is the new work's: losing its foreground gives a gap or a tail over the bounds below, red.
 *   No trace in [RUNNING_TIMEOUT_MS] (a foreground refused, or never asked for): `handover=false` and no samples.
 *   One line is logged at the end:
 *   `background_replace done case=<replace|start> first_running=<bool> filter_off=<bool> new_id=<uuid|none>
 *   handover=<bool> samples=<n> fg_samples=<n> gaps=<n> max_gap_ms=<n> tail_ms=<n> held=<bool> end=<states>
 *   sdk=<n>`. `held`: in the foreground in the samples to the end, with at most one gap of at most [GAP_MS] (the
 *   handover) and a last gap, as the work ends, of at most [TAIL_MS]. The worker's own trace (`app scan: foreground
 *   entered work=<id>`) and «foreground refused» warning, and the reason Android gives for allowing a foreground start
 *   (`dumpsys activity services`, or ActivityManager's «Background started FGS» line), are read by CI.
 * - [BACKGROUND_START] (the app in the back, none running): the module on and its rows
 *   deleted from here, then «Analizar ahora» with no hold; the new work is followed and logged as by [REPLACE]
 *   (`case=start`; `first_running` is then whether one was running before, expected false).
 * - [END]: the hold flag removed and the module off again, as the following CI steps expect.
 */
@Suppress("TooManyFunctions") // One function per action and per step of following the new work.
class E2eAppScanReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val app = context.applicationContext
        val action = intent.action
        val pending = goAsync()
        scope.launch {
            var finished = false
            val finish = {
                if (!finished) {
                    finished = true
                    pending.finish()
                }
            }
            try {
                when (action) {
                    START -> start(app)
                    REPLACE -> replace(app, finish, fromBackground = false)
                    BACKGROUND_START -> replace(app, finish, fromBackground = true)
                    END -> end(app)
                    else -> Log.w(TAG, "e2e app scan receiver: unknown action $action")
                }
            } catch (
                @Suppress("TooGenericExceptionCaught") e: Exception,
            ) {
                Log.e(TAG, "e2e background_replace failed in $action: ${e.javaClass.name}")
                safeLog("e2e background_replace failed", e)
            } finally {
                finish()
            }
        }
    }

    private suspend fun start(app: Context) {
        val graph = (app as EgtKorinApplication).graph
        val hold = holdFile(app)
        hold.parentFile?.mkdirs()
        hold.writeText("")
        moduleOnWithoutRows(graph)
        Log.i(TAG, "e2e background_replace start hold=${hold.isFile} enqueued=${graph.resumeAppScan()}")
    }

    /** The app scan module on and its rows deleted, so that a `FULL` run has the whole scan to do. */
    private suspend fun moduleOnWithoutRows(graph: AppGraph) {
        graph.settings.update { it.copy(appScanEnabled = true) }
        val dao = graph.db.appScans()
        dao
            .all()
            .map { it.packageName }
            .chunked(DELETE_CHUNK)
            .forEach { dao.delete(it) }
    }

    private suspend fun end(app: Context) {
        val graph = (app as EgtKorinApplication).graph
        holdFile(app).delete()
        graph.settings.update { it.copy(appScanEnabled = false) }
        Log.i(TAG, "e2e background_replace end: hold removed, module off")
    }

    private suspend fun replace(
        app: Context,
        enqueued: () -> Unit,
        fromBackground: Boolean,
    ) {
        val graph = (app as EgtKorinApplication).graph
        val work = WorkManager.getInstance(app)
        val before = full(work)
        // [BACKGROUND_START]: the module turned on here, in the back (its own enqueue, if any, is replaced below).
        if (fromBackground) moduleOnWithoutRows(graph)
        val firstRunning = before.any { it.state == WorkInfo.State.RUNNING }
        val filterOff = graph.filterStatus.state.value == FilterState.Off
        holdFile(app).delete()
        val started =
            try {
                graph.resumeAppScan()
            } finally {
                enqueued()
            }
        Log.i(TAG, "e2e background_replace enqueued=$started first_running=$firstRunning")
        val earlier = before.map { it.id }.toSet()
        // Real, not «every earlier work finished» (re-review 3 m-R3-3): REPLACE deletes the old WorkSpec.
        val handover =
            waitFor(RUNNING_TIMEOUT_MS) {
                mine(work, earlier).any {
                    it.state == WorkInfo.State.RUNNING && TestHooks.traced("$ENTERED${it.id}")
                }
            }
        val notifications = checkNotNull(app.getSystemService(NotificationManager::class.java))
        val samples = if (handover) sample(work, earlier, notifications) else Samples()
        waitFor(END_TIMEOUT_MS) { allFinished(mine(work, earlier)) }
        val mine = mine(work, earlier).filter { it.state != WorkInfo.State.CANCELLED }
        val end = mine.map { it.state }
        Log.i(
            TAG,
            "e2e background_replace done case=${if (fromBackground) "start" else "replace"} " +
                "first_running=$firstRunning filter_off=$filterOff " +
                "new_id=${mine.singleOrNull()?.id ?: "none"} handover=$handover ${samples.line()} " +
                "end=${end.joinToString(",").ifEmpty { "none" }} sdk=${Build.VERSION.SDK_INT}",
        )
    }

    /** The id-3 foreground notification, sampled every [SAMPLE_MS] until every new work has finished. */
    private suspend fun sample(
        work: WorkManager,
        earlier: Set<UUID>,
        notifications: NotificationManager,
    ): Samples {
        val samples = Samples()
        val until = SystemClock.elapsedRealtime() + END_TIMEOUT_MS
        while (SystemClock.elapsedRealtime() < until) {
            if (allFinished(mine(work, earlier))) break
            samples.add(SystemClock.elapsedRealtime(), foregroundNow(notifications))
            delay(SAMPLE_MS)
        }
        samples.close(SystemClock.elapsedRealtime())
        return samples
    }

    private fun allFinished(works: List<WorkInfo>): Boolean = works.isNotEmpty() && works.all { it.state.isFinished }

    private fun full(work: WorkManager): List<WorkInfo> {
        val infos = work.getWorkInfosForUniqueWork(AppScanScheduler.FULL_WORK)
        return infos.get()
    }

    private fun mine(
        work: WorkManager,
        earlier: Set<UUID>,
    ): List<WorkInfo> = full(work).filter { it.id !in earlier }

    private fun foregroundNow(notifications: NotificationManager): Boolean =
        notifications.activeNotifications.any {
            it.id == AppScanWorker.NOTIFICATION_ID &&
                it.tag == null &&
                it.notification.flags and Notification.FLAG_FOREGROUND_SERVICE != 0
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

    /** The foreground samples of the new work: how many, and its gaps (from the first sample down to the next up). */
    private class Samples {
        private var count = 0
        private var up = 0
        private var gaps = 0
        private var maxGapMs = 0L
        private var tailMs = 0L
        private var downSince = -1L

        fun add(
            at: Long,
            foreground: Boolean,
        ) {
            count++
            if (foreground) {
                up++
                if (downSince >= 0) {
                    gaps++
                    maxGapMs = maxOf(maxGapMs, at - downSince)
                    downSince = -1
                }
            } else if (downSince < 0) {
                downSince = at
            }
        }

        /** A gap still open at the end is the tail (the work's foreground ends with it), not a gap. */
        fun close(at: Long) {
            if (downSince >= 0) tailMs = at - downSince
        }

        private fun held(): Boolean = up > 0 && gaps <= 1 && maxGapMs <= GAP_MS && tailMs <= TAIL_MS

        fun line(): String {
            val gapsPart = "gaps=$gaps max_gap_ms=$maxGapMs tail_ms=$tailMs"
            return "samples=$count fg_samples=$up $gapsPart held=${held()}"
        }
    }

    companion object {
        const val START = "io.github.egt17baa.egtkorin.e2e.APP_SCAN_START"
        const val REPLACE = "io.github.egt17baa.egtkorin.e2e.APP_SCAN_REPLACE"
        const val END = "io.github.egt17baa.egtkorin.e2e.APP_SCAN_END"
        const val BACKGROUND_START = "io.github.egt17baa.egtkorin.e2e.APP_SCAN_BACKGROUND_START"
        private const val TAG = "EgtKorinE2E"
        private const val ENTERED = "app scan: foreground entered work="
        private const val DELETE_CHUNK = 500
        private const val POLL_MS = 100L
        private const val SAMPLE_MS = 50L
        private const val GAP_MS = 100L
        private const val TAIL_MS = 2_000L
        private const val RUNNING_TIMEOUT_MS = 60_000L
        private const val END_TIMEOUT_MS = 15 * 60_000L
        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        private fun holdFile(app: Context) = File(File(app.filesDir, "test-hooks"), AppScanWorker.HOLD_FLAG)
    }
}
