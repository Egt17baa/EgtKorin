// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.app.Notification
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Looper
import androidx.work.ExistingWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.ListenableWorker
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.TestWorkManager
import io.github.egt17baa.egtkorin.foregroundServiceBehavior
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger

/**
 * What the workers of these tests do. WorkManager is initialised once per test JVM (its instance is static), so its
 * worker factory reads this object, which every test resets.
 */
private object Doubles {
    /** What the progress names as the app being scanned: it must never reach the notification. */
    const val SECRET_APP = "com.example.secretbank"

    val modes: MutableList<ScanMode> = Collections.synchronizedList(mutableListOf())
    val foregrounds: MutableList<ForegroundInfo> = Collections.synchronizedList(mutableListOf())
    val cancelled: MutableList<ScanMode> = Collections.synchronizedList(mutableListOf())
    val foregroundCalls = AtomicInteger()
    val progress = MutableStateFlow(ScanProgress.IDLE)

    @Volatile var finished = true

    /** Thrown by every foreground call from the [failFrom]th (1-based) on. */
    @Volatile var foregroundError: Exception? = null

    @Volatile var failFrom = 1

    /** When set, every run waits for it (so a test can pause or disable work while it runs). */
    @Volatile var gate: CompletableDeferred<Unit>? = null

    /** Progress the run publishes, one value every [STEP_MS], after the gate. */
    @Volatile var steps: List<ScanProgress> = emptyList()

    /** The run then waits (at most [WAIT_MS]) until this many foreground calls were made. */
    @Volatile var awaitForegroundCalls = 0

    /** When set, the first notification update (the second foreground call) waits for it; see [events]. */
    @Volatile var holdUpdate: CompletableDeferred<Unit>? = null
    val events: MutableList<String> = Collections.synchronizedList(mutableListOf())

    const val STEP_MS = 20L
    const val WAIT_MS = 5_000L

    fun reset() {
        modes.clear()
        foregrounds.clear()
        cancelled.clear()
        foregroundCalls.set(0)
        progress.value = ScanProgress(running = true, done = 1, total = 2, current = SECRET_APP)
        finished = true
        foregroundError = null
        failFrom = 1
        gate?.complete(Unit)
        gate = null
        steps = emptyList()
        awaitForegroundCalls = 0
        holdUpdate?.complete(Unit)
        holdUpdate = null
        events.clear()
    }

    fun run(): AppScanRun =
        AppScanRun(
            run = { mode ->
                modes += mode
                try {
                    gate?.await()
                } catch (e: CancellationException) {
                    cancelled += mode
                    throw e
                }
                for (step in steps) {
                    progress.value = step
                    delay(STEP_MS)
                }
                withTimeoutOrNull(WAIT_MS) { while (foregroundCalls.get() < awaitForegroundCalls) delay(1) }
                if (holdUpdate != null) {
                    withTimeoutOrNull(WAIT_MS) { while ("update-started" !in events) delay(1) }
                    events += "run-returned"
                }
                finished
            },
            progress = progress,
            foreground = { info ->
                val call = foregroundCalls.incrementAndGet()
                foregroundError?.let { if (call >= failFrom) throw it }
                val hold = holdUpdate
                if (call == 2 && hold != null) {
                    events += "update-started"
                    try {
                        hold.await()
                    } catch (e: CancellationException) {
                        events += "update-cancelled"
                        throw e
                    }
                    events += "update-done"
                }
                foregrounds += info
            },
            notificationIntervalMs = 0,
        )
}

private class DoublesFactory : WorkerFactory() {
    override fun createWorker(
        appContext: Context,
        workerClassName: String,
        workerParameters: WorkerParameters,
    ): ListenableWorker? =
        if (workerClassName == AppScanWorker::class.java.name) {
            AppScanWorker(appContext, workerParameters) { Doubles.run() }
        } else {
            null
        }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppScanWorkerTest {
    private val context: Application = RuntimeEnvironment.getApplication()
    private val work: WorkManager get() = WorkManager.getInstance(context)

    @Before
    fun setUp() {
        Doubles.reset()
        TestWorkManager.ensure(context, DoublesFactory())
        work.cancelAllWork().result.get()
        work.pruneWork().result.get()
    }

    /** The unique work [name]'s latest request, once [done] holds for it (the main looper runs `startWork`). */
    private fun awaitWork(
        name: String,
        done: (WorkInfo) -> Boolean,
    ): WorkInfo {
        val until = System.currentTimeMillis() + WAIT_MS
        while (true) {
            shadowOf(Looper.getMainLooper()).idle()
            val info = work.getWorkInfosForUniqueWork(name).get().lastOrNull()
            if (info != null && done(info)) return info
            check(System.currentTimeMillis() < until) { "$name never got there: $info" }
            Thread.sleep(POLL_MS)
        }
    }

    private fun finished(info: WorkInfo) = info.state.isFinished

    private fun retried(info: WorkInfo) = info.state == WorkInfo.State.ENQUEUED && info.runAttemptCount >= 1

    private fun startFull() = runBlocking { AppScanScheduler.startFull(context) }

    private fun latest(name: String): WorkInfo? = work.getWorkInfosForUniqueWork(name).get().lastOrNull()

    private fun releaseGate() {
        val gate = Doubles.gate
        Doubles.gate = null
        gate?.complete(Unit)
    }

    @Test
    fun full_work_runs_in_the_foreground_and_succeeds() {
        startFull()

        val info = awaitWork(AppScanScheduler.FULL_WORK, ::finished)

        assertEquals(WorkInfo.State.SUCCEEDED, info.state)
        assertEquals(listOf(ScanMode.FULL), Doubles.modes)
        // The first call enters the foreground; any later one is a progress update of the same notification (M2).
        assertTrue(Doubles.foregrounds.isNotEmpty())
        for (foreground in Doubles.foregrounds) {
            assertEquals(AppScanWorker.NOTIFICATION_ID, foreground.notificationId)
            assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE, foreground.foregroundServiceType)
            assertEquals(AppScanWorker.CHANNEL, foreground.notification.channelId)
        }
    }

    /**
     * The debug build's hold (re-review 27+28 N7): while `test-hooks/app-scan-hold` exists a FULL run is in the
     * foreground and RUNNING but has not started to scan; once the flag goes, it scans and succeeds.
     */
    @Test
    fun full_work_held_by_the_debug_flag_until_it_goes() {
        val hold = File(File(context.filesDir, "test-hooks"), AppScanWorker.HOLD_FLAG)
        hold.parentFile?.mkdirs()
        hold.writeText("")
        try {
            startFull()
            awaitWork(AppScanScheduler.FULL_WORK) {
                it.state == WorkInfo.State.RUNNING && Doubles.foregroundCalls.get() >= 1
            }
            Thread.sleep(HOLD_CHECK_MS)
            assertEquals(WorkInfo.State.RUNNING, latest(AppScanScheduler.FULL_WORK)?.state)
            assertTrue("held before the scan: ${Doubles.modes}", Doubles.modes.isEmpty())
        } finally {
            hold.delete()
        }
        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)
        assertEquals(listOf(ScanMode.FULL), Doubles.modes)
    }

    @Test
    fun foreground_refused_scan_continues_and_requeues() {
        Doubles.foregroundError = IllegalStateException("ForegroundServiceStartNotAllowedException")
        Doubles.finished = false // cut short: WorkManager runs it again later

        startFull()

        val info = awaitWork(AppScanScheduler.FULL_WORK, ::retried)
        assertEquals(listOf(ScanMode.FULL), Doubles.modes)
        assertTrue(Doubles.foregrounds.isEmpty())
        assertEquals(1, info.runAttemptCount)
    }

    @Test
    fun reconcile_and_changes_never_enter_the_foreground() {
        AppScanScheduler.reconcileSoon(context)
        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.RECONCILE_WORK, ::finished).state)

        AppScanScheduler.enable(context, FirstScan.DONE)
        awaitWork(AppScanScheduler.PERIODIC_WORK) { it.runAttemptCount == 0 && ScanMode.CHANGES in Doubles.modes }

        assertTrue(Doubles.foregrounds.isEmpty())
        assertEquals(ScanMode.RECONCILE, Doubles.modes.first())
    }

    @Test
    fun enable_runs_full_until_the_initial_scan_is_done() {
        AppScanScheduler.enable(context, FirstScan.PENDING)

        awaitWork(AppScanScheduler.FULL_WORK, ::finished)
        assertTrue(ScanMode.FULL in Doubles.modes)
        assertTrue(work.getWorkInfosForUniqueWork(AppScanScheduler.RECONCILE_WORK).get().isEmpty())
        val periodic = work.getWorkInfosForUniqueWork(AppScanScheduler.PERIODIC_WORK).get().single()
        assertEquals(15L * 60 * 1000, periodic.periodicityInfo?.repeatIntervalMillis)
    }

    @Test
    fun pause_holds_across_enable() {
        val cursor = MemoryCursor()
        Doubles.gate = CompletableDeferred()
        startFull()
        awaitWork(AppScanScheduler.FULL_WORK) { it.state == WorkInfo.State.RUNNING && ScanMode.FULL in Doubles.modes }

        assertTrue(runBlocking { pauseAppScan(cursor, { 7L }) { AppScanScheduler.cancelFull(context) } })

        val paused = awaitWork(AppScanScheduler.FULL_WORK, ::finished)
        assertEquals(WorkInfo.State.CANCELLED, paused.state)
        awaitCondition { ScanMode.FULL in Doubles.cancelled }
        assertEquals(7L, cursor.state.value.firstScanPausedMs)

        // A process start with the module on: the observer reads PAUSED (app_scan_setting_drives_scheduler).
        AppScanScheduler.enable(context, FirstScan.PAUSED)
        assertEquals(paused.id, latest(AppScanScheduler.FULL_WORK)?.id)
        assertTrue(latest(AppScanScheduler.PERIODIC_WORK) != null)
        assertEquals(1, Doubles.modes.count { it == ScanMode.FULL })

        releaseGate()
        assertTrue(runBlocking { resumeAppScan(cursor) { AppScanScheduler.startFull(context) } }) // «Reanudar»
        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)
        assertNull(cursor.state.value.firstScanPausedMs)
        assertEquals(2, Doubles.modes.count { it == ScanMode.FULL })
    }

    @Test
    fun resume_replaces_a_full_run_waiting_to_retry() {
        Doubles.finished = false
        startFull()
        val waiting = awaitWork(AppScanScheduler.FULL_WORK, ::retried) // backoff: 30 s at least

        Doubles.finished = true
        startFull() // «Reanudar»

        val info = awaitWork(AppScanScheduler.FULL_WORK, ::finished)
        assertEquals(WorkInfo.State.SUCCEEDED, info.state)
        assertTrue("a new run, not the one waiting", info.id != waiting.id)
        assertEquals(listOf(ScanMode.FULL, ScanMode.FULL), Doubles.modes)
    }

    @Test
    fun resume_replaces_a_running_full_run() {
        Doubles.gate = CompletableDeferred()
        startFull()
        val running =
            awaitWork(AppScanScheduler.FULL_WORK) {
                it.state == WorkInfo.State.RUNNING && ScanMode.FULL in Doubles.modes
            }

        startFull() // «Analizar ahora» while it runs: a fresh run, the saved rows stay

        awaitCondition { ScanMode.FULL in Doubles.cancelled }
        val held = work.getWorkInfoById(running.id).get()
        assertTrue("$held", held == null || held.state == WorkInfo.State.CANCELLED)
        val replacement = latest(AppScanScheduler.FULL_WORK)
        assertTrue(replacement != null && replacement.id != running.id)
        releaseGate()
        val info = awaitWork(AppScanScheduler.FULL_WORK, ::finished)
        assertEquals(replacement?.id, info.id)
        assertEquals(WorkInfo.State.SUCCEEDED, info.state)
    }

    @Test
    fun resume_right_after_pause_starts_a_new_full_run() {
        val cursor = MemoryCursor()
        Doubles.gate = CompletableDeferred()
        startFull()
        val first =
            awaitWork(AppScanScheduler.FULL_WORK) {
                it.state == WorkInfo.State.RUNNING && ScanMode.FULL in Doubles.modes
            }

        // «Pausar» and at once «Reanudar», nothing awaited between them, through the real scheduler.
        val answers =
            runBlocking {
                val paused = pauseAppScan(cursor, { 7L }) { AppScanScheduler.cancelFull(context) }
                Doubles.gate = null // the new run does not wait; the held one stays held until it is cancelled
                val resumed = resumeAppScan(cursor) { AppScanScheduler.startFull(context) }
                paused to resumed
            }

        assertEquals(true to true, answers)
        assertNull(cursor.state.value.firstScanPausedMs)
        val info = awaitWork(AppScanScheduler.FULL_WORK) { it.id != first.id && it.state.isFinished }
        assertEquals(WorkInfo.State.SUCCEEDED, info.state)
        assertEquals(2, Doubles.modes.count { it == ScanMode.FULL })
        awaitCondition { ScanMode.FULL in Doubles.cancelled }
    }

    @Test
    fun enable_replaces_a_reconcile_already_enqueued() {
        Doubles.gate = CompletableDeferred()
        AppScanScheduler.reconcileSoon(context)
        val first = awaitWork(AppScanScheduler.RECONCILE_WORK) { it.state == WorkInfo.State.RUNNING }

        AppScanScheduler.enable(context, FirstScan.DONE)

        awaitCondition { ScanMode.RECONCILE in Doubles.cancelled }
        // REPLACE cancels the run and drops its record.
        val replaced = work.getWorkInfoById(first.id).get()
        assertTrue("$replaced", replaced == null || replaced.state == WorkInfo.State.CANCELLED)
        releaseGate()
        val info = awaitWork(AppScanScheduler.RECONCILE_WORK, ::finished)
        assertTrue(info.id != first.id)
        assertEquals(WorkInfo.State.SUCCEEDED, info.state)
    }

    // ---- the FULL run's notification (M2) ----

    @Test
    fun full_work_shows_progress_in_its_notification() {
        Doubles.steps = listOf(ScanProgress(running = true, done = 3, total = 4, current = Doubles.SECRET_APP))
        Doubles.awaitForegroundCalls = 2
        startFull()

        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)

        val first = Doubles.foregrounds.first().notification
        assertTrue(first.extras.getBoolean(Notification.EXTRA_PROGRESS_INDETERMINATE))
        assertEquals("Checking the installed apps…", first.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
        val updates = Doubles.foregrounds.drop(1)
        assertTrue(updates.isNotEmpty())
        for (update in updates) {
            assertEquals(AppScanWorker.NOTIFICATION_ID, update.notificationId)
            assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE, update.foregroundServiceType)
        }
        // Director decisions 6 §8: the entry into the foreground and every update are shown at once, not after
        // Android 12+'s deferral of about 10 s.
        for (foreground in Doubles.foregrounds) {
            assertEquals(Notification.FOREGROUND_SERVICE_IMMEDIATE, foreground.notification.foregroundServiceBehavior())
        }
        val last = updates.last().notification
        assertEquals(Notification.CATEGORY_PROGRESS, last.category)
        assertTrue(last.flags and Notification.FLAG_ONLY_ALERT_ONCE != 0)
        assertEquals(4, last.extras.getInt(Notification.EXTRA_PROGRESS_MAX))
        assertEquals(3, last.extras.getInt(Notification.EXTRA_PROGRESS))
        assertFalse(last.extras.getBoolean(Notification.EXTRA_PROGRESS_INDETERMINATE))
        val text = last.extras.getCharSequence(Notification.EXTRA_TEXT).toString()
        assertEquals("Checking the installed apps: 3 of 4", text)
        assertTrue(last.contentIntent != null)
    }

    @Test
    fun scan_notification_tap_reuses_the_open_activity() {
        // CRY-019: the same PendingIntent record as every other plain tap, so whichever is created first, the flags
        // that keep a single MainActivity are there.
        startFull()
        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)

        val reuse = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
        for (foreground in Doubles.foregrounds) {
            val tap = shadowOf(foreground.notification.contentIntent)
            assertEquals(ComponentName(context, MainActivity::class.java), tap.savedIntent.component)
            assertEquals(reuse, tap.savedIntent.flags and reuse)
            assertNull(tap.savedIntent.action)
            assertEquals(0, tap.requestCode)
            assertEquals(PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT, tap.flags)
        }
        // Asked for after the scan's notification, the plain tap still carries them.
        assertEquals(reuse, shadowOf(AppIntents.openApp(context)).savedIntent.flags and reuse)
    }

    @Test
    fun refused_foreground_gets_no_notification_update() {
        Doubles.foregroundError = IllegalStateException("ForegroundServiceStartNotAllowedException")
        Doubles.steps = List(5) { ScanProgress(running = true, done = it, total = 5, current = null) }
        startFull()

        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)

        assertEquals("only the refused call", 1, Doubles.foregroundCalls.get())
        assertTrue(Doubles.foregrounds.isEmpty())
    }

    @Test
    fun failed_notification_update_stops_the_updates() {
        Doubles.foregroundError = IllegalStateException("notification rejected")
        Doubles.failFrom = 2
        Doubles.steps = List(5) { ScanProgress(running = true, done = it, total = 5, current = null) }
        Doubles.awaitForegroundCalls = 2
        startFull()

        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)

        assertEquals("the foreground, then one failed update", 2, Doubles.foregroundCalls.get())
        assertEquals(listOf(ScanMode.FULL), Doubles.modes)
    }

    @Test
    fun notification_update_in_flight_finishes_before_the_work_ends() {
        val hold = CompletableDeferred<Unit>()
        Doubles.holdUpdate = hold
        startFull()

        awaitCondition { "run-returned" in Doubles.events }
        Thread.sleep(HOLD_MS) // the scan is over; the work waits for the update in flight
        val waiting = latest(AppScanScheduler.FULL_WORK)
        assertEquals(WorkInfo.State.RUNNING, waiting?.state)
        hold.complete(Unit)

        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)
        assertEquals(listOf("update-started", "run-returned", "update-done"), Doubles.events.toList())
    }

    @Test
    fun progress_notification_names_no_app() {
        Doubles.steps =
            listOf(
                ScanProgress(running = true, done = 1, total = 3, current = Doubles.SECRET_APP),
                ScanProgress(running = true, done = 0, total = 0, current = Doubles.SECRET_APP),
            )
        Doubles.awaitForegroundCalls = 3
        startFull()
        awaitWork(AppScanScheduler.FULL_WORK, ::finished)

        assertTrue(Doubles.foregrounds.size >= 2)
        for (info in Doubles.foregrounds) {
            val n = info.notification

            @Suppress("DEPRECATION") // Every extra, whatever its type: none may name the app.
            val shown = n.extras.keySet().map { n.extras.get(it).toString() } + listOfNotNull(n.tickerText?.toString())
            assertTrue(shown.toString(), shown.none { Doubles.SECRET_APP in it || "secret" in it.lowercase() })
        }
    }

    @Test
    fun disable_cancels_all_work() {
        Doubles.gate = CompletableDeferred()
        AppScanScheduler.enable(context, FirstScan.PENDING)
        AppScanScheduler.reconcileSoon(context)
        awaitWork(AppScanScheduler.FULL_WORK) { it.state == WorkInfo.State.RUNNING }

        AppScanScheduler.disable(context)

        val names = listOf(AppScanScheduler.PERIODIC_WORK, AppScanScheduler.FULL_WORK, AppScanScheduler.RECONCILE_WORK)
        for (name in names) {
            assertEquals(name, WorkInfo.State.CANCELLED, awaitWork(name, ::finished).state)
        }
    }

    @Test
    fun full_running_follows_the_full_work() {
        val running = AppScanScheduler.fullRunning(context)

        fun awaitRunning(expected: Boolean) =
            assertTrue(runBlocking { withTimeoutOrNull(WAIT_MS) { running.first { it == expected } } } != null)

        assertFalse("nothing enqueued", runBlocking { running.first() })

        Doubles.finished = false // cut short: enqueued again, waiting for its retry
        startFull()
        awaitWork(AppScanScheduler.FULL_WORK, ::retried)
        awaitRunning(false)
        assertFalse("ENQUEUED for a retry is not running", runBlocking { running.first() })

        Doubles.finished = true
        Doubles.gate = CompletableDeferred()
        startFull()
        awaitWork(AppScanScheduler.FULL_WORK) { it.state == WorkInfo.State.RUNNING && Doubles.modes.size == 2 }
        awaitRunning(true)

        releaseGate()
        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)
        awaitRunning(false)
    }

    @Test
    fun work_without_a_mode_fails() {
        work.enqueueUniqueWork("no-mode", ExistingWorkPolicy.KEEP, OneTimeWorkRequestBuilder<AppScanWorker>().build())

        assertEquals(WorkInfo.State.FAILED, awaitWork("no-mode", ::finished).state)
        assertTrue(Doubles.modes.isEmpty())
    }

    // ---- the AppGraph observer ----

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun app_scan_setting_drives_scheduler() =
        runTest {
            val settings = MutableStateFlow(Settings(appScanEnabled = true))
            val cursor = MemoryCursor()
            cursor.state.value = ScanCursor(firstScanPausedMs = 1)
            val calls = mutableListOf<String>()
            backgroundScope.launch {
                followAppScanSetting(settings, cursor, { calls += "enable($it)" }, { calls += "disable" })
            }
            runCurrent()
            settings.value = Settings(appScanEnabled = true, scanSystemApps = true) // not this setting: nothing
            runCurrent()
            settings.value = Settings(appScanEnabled = false)
            runCurrent()
            settings.value = Settings(appScanEnabled = true)
            runCurrent()
            cursor.state.value = ScanCursor(initialScanDoneMs = 1)
            settings.value = Settings(appScanEnabled = false)
            runCurrent()
            settings.value = Settings(appScanEnabled = true)
            runCurrent()
            cursor.broken = true
            settings.value = Settings(appScanEnabled = false)
            runCurrent()
            settings.value = Settings(appScanEnabled = true)
            runCurrent()

            assertEquals(
                listOf(
                    "enable(PAUSED)",
                    "disable",
                    "enable(PENDING)",
                    "disable",
                    "enable(DONE)",
                    "disable",
                    "enable(PENDING)",
                ),
                calls,
            )
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun module_off_clears_the_pause() =
        runTest {
            val settings = MutableStateFlow(Settings(appScanEnabled = true))
            val cursor = MemoryCursor()
            cursor.state.value = ScanCursor(sequence = 4, firstScanPausedMs = 1, firstScanStartedMs = 1)
            val calls = mutableListOf<String>()
            backgroundScope.launch {
                followAppScanSetting(
                    settings,
                    cursor,
                    { calls += "enable($it)" },
                    {
                        calls += "disable(paused=${cursor.state.value.firstScanPausedMs})"
                    },
                )
            }
            runCurrent()
            settings.value = Settings(appScanEnabled = false)
            runCurrent()

            assertEquals(listOf("enable(PAUSED)", "disable(paused=1)"), calls)
            assertEquals("cleared after disable()", ScanCursor(sequence = 4), cursor.state.value)

            settings.value = Settings(appScanEnabled = true)
            runCurrent()
            assertEquals("switched on again: the first pass starts", "enable(PENDING)", calls.last())
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun scheduler_failure_is_contained_by_the_observer() =
        runTest {
            val settings = MutableStateFlow(Settings(appScanEnabled = true))
            val calls = mutableListOf<String>()
            backgroundScope.launch {
                followAppScanSetting(
                    settings,
                    MemoryCursor(),
                    {
                        calls += "enable"
                        error("WorkManager not initialised")
                    },
                    { calls += "disable" },
                )
            }
            runCurrent()
            settings.value = Settings(appScanEnabled = false)
            runCurrent()

            assertEquals(listOf("enable", "disable"), calls)
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun observer_survives_a_failed_settings_read() =
        runTest {
            val settings = FailingSettings(failures = 2)
            val calls = mutableListOf<String>()
            backgroundScope.observe(settings.values, calls)
            runCurrent()
            assertEquals(1, settings.subscriptions)
            advanceTimeBy(999)
            assertEquals("waits 1 s before the first retry", 1, settings.subscriptions)
            advanceTimeBy(2)
            assertEquals(2, settings.subscriptions)
            advanceTimeBy(1_998)
            assertEquals("then 2 s", 2, settings.subscriptions)
            advanceTimeBy(2)
            assertEquals(3, settings.subscriptions)

            assertEquals(listOf("enable(PENDING)"), calls)
            settings.state.value = Settings(appScanEnabled = false)
            runCurrent()
            assertEquals(listOf("enable(PENDING)", "disable"), calls)
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun observer_does_not_repeat_enable_for_the_same_value_after_a_retry() =
        runTest {
            val settings = FailingSettings(failures = 1, emitBeforeFailing = true)
            val calls = mutableListOf<String>()
            backgroundScope.observe(settings.values, calls)
            runCurrent()
            advanceTimeBy(1_001)

            assertEquals(2, settings.subscriptions)
            assertEquals("the same value read again calls nothing", listOf("enable(PENDING)"), calls)
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun observer_sees_a_change_made_while_it_was_retrying() =
        runTest {
            val settings = FailingSettings(failures = 1, emitBeforeFailing = true)
            val calls = mutableListOf<String>()
            backgroundScope.observe(settings.values, calls)
            runCurrent()
            assertEquals(listOf("enable(PENDING)"), calls)
            settings.state.value = Settings(appScanEnabled = false)
            advanceTimeBy(1_001)

            assertEquals(2, settings.subscriptions)
            assertEquals(listOf("enable(PENDING)", "disable"), calls)
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun observer_retry_stops_on_cancellation() =
        runTest {
            // A cancellation from the settings flow ends the observer: it is never retried.
            val cancelling = FailingSettings(failures = 1, error = CancellationException("store scope cancelled"))
            val calls = mutableListOf<String>()
            val ended = backgroundScope.observe(cancelling.values, calls)
            runCurrent()
            advanceTimeBy(120_000)
            assertEquals(1, cancelling.subscriptions)
            assertTrue(ended.isCompleted)

            // Cancelling the observer while it waits for a retry ends it there.
            val failing = FailingSettings(failures = 1)
            val observer = backgroundScope.observe(failing.values, calls)
            runCurrent()
            observer.cancel()
            advanceTimeBy(120_000)
            assertEquals(1, failing.subscriptions)
            assertTrue(calls.isEmpty())
        }

    /** [followAppScanSetting] on [settings] with an empty cursor, each call of the scheduler recorded in [calls]. */
    private fun CoroutineScope.observe(
        settings: Flow<Settings>,
        calls: MutableList<String>,
    ) = launch { followAppScanSetting(settings, MemoryCursor(), { calls += "enable($it)" }, { calls += "disable" }) }

    /**
     * Settings whose first [failures] subscriptions throw [error] (after emitting the current value when
     * [emitBeforeFailing]); later ones follow [state].
     */
    private class FailingSettings(
        private var failures: Int,
        private val emitBeforeFailing: Boolean = false,
        private val error: Exception = IllegalStateException("settings flow failed"),
    ) {
        val state = MutableStateFlow(Settings(appScanEnabled = true))
        var subscriptions = 0

        val values: Flow<Settings> =
            flow {
                subscriptions++
                if (failures > 0) {
                    failures--
                    if (emitBeforeFailing) emit(state.value)
                    throw error
                }
                emitAll(state)
            }
    }

    private fun awaitCondition(condition: () -> Boolean) {
        val until = System.currentTimeMillis() + WAIT_MS
        while (!condition()) {
            shadowOf(Looper.getMainLooper()).idle()
            check(System.currentTimeMillis() < until) { "condition never held" }
            Thread.sleep(POLL_MS)
        }
    }

    private class MemoryCursor : ScanCursorStore {
        val state = MutableStateFlow(ScanCursor())
        var broken = false

        override val cursor: Flow<ScanCursor>
            get() = if (broken) flow { throw IOException("unreadable cursor") } else state

        override suspend fun update(transform: (ScanCursor) -> ScanCursor) {
            state.value = transform(state.value)
        }
    }

    private companion object {
        const val WAIT_MS = 10_000L
        const val POLL_MS = 10L
        const val HOLD_MS = 300L
        const val HOLD_CHECK_MS = 400L
    }
}
