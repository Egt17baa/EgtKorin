// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Looper
import androidx.work.Configuration
import androidx.work.ExistingWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.ListenableWorker
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.IOException
import java.util.Collections
import java.util.concurrent.Executors

/**
 * What the workers of these tests do. WorkManager is initialised once per test JVM (its instance is static), so its
 * worker factory reads this object, which every test resets.
 */
private object Doubles {
    val modes: MutableList<ScanMode> = Collections.synchronizedList(mutableListOf())
    val foregrounds: MutableList<ForegroundInfo> = Collections.synchronizedList(mutableListOf())
    val cancelled: MutableList<ScanMode> = Collections.synchronizedList(mutableListOf())

    @Volatile var finished = true

    @Volatile var foregroundError: Exception? = null

    /** When set, every run waits for it (so a test can pause or disable work while it runs). */
    @Volatile var gate: CompletableDeferred<Unit>? = null

    fun reset() {
        modes.clear()
        foregrounds.clear()
        cancelled.clear()
        finished = true
        foregroundError = null
        gate = null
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
                finished
            },
            progress = MutableStateFlow(ScanProgress(running = true, done = 1, total = 2, current = "a")),
            foreground = { info ->
                foregroundError?.let { throw it }
                foregrounds += info
            },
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
        if (!WorkManager.isInitialized()) {
            // Worker threads, not the test (main) thread: Room refuses the main thread, and startWork runs there.
            val threads = Executors.newFixedThreadPool(2)
            val configuration =
                Configuration
                    .Builder()
                    .setExecutor(threads)
                    .setTaskExecutor(threads)
                    .setWorkerFactory(DoublesFactory())
                    .build()
            WorkManager.initialize(context, configuration)
        }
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

    @Test
    fun full_work_runs_in_the_foreground_and_succeeds() {
        AppScanScheduler.scanNow(context)

        val info = awaitWork(AppScanScheduler.FULL_WORK, ::finished)

        assertEquals(WorkInfo.State.SUCCEEDED, info.state)
        assertEquals(listOf(ScanMode.FULL), Doubles.modes)
        val foreground = Doubles.foregrounds.single()
        assertEquals(AppScanWorker.NOTIFICATION_ID, foreground.notificationId)
        assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE, foreground.foregroundServiceType)
        assertEquals(AppScanWorker.CHANNEL, foreground.notification.channelId)
    }

    @Test
    fun foreground_refused_scan_continues_and_requeues() {
        Doubles.foregroundError = IllegalStateException("ForegroundServiceStartNotAllowedException")
        Doubles.finished = false // cut short: WorkManager runs it again later

        AppScanScheduler.scanNow(context)

        val info = awaitWork(AppScanScheduler.FULL_WORK, ::retried)
        assertEquals(listOf(ScanMode.FULL), Doubles.modes)
        assertTrue(Doubles.foregrounds.isEmpty())
        assertEquals(1, info.runAttemptCount)
    }

    @Test
    fun reconcile_and_changes_never_enter_the_foreground() {
        AppScanScheduler.reconcileSoon(context)
        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.RECONCILE_WORK, ::finished).state)

        AppScanScheduler.enable(context, initialScanDone = true)
        awaitWork(AppScanScheduler.PERIODIC_WORK) { it.runAttemptCount == 0 && ScanMode.CHANGES in Doubles.modes }

        assertTrue(Doubles.foregrounds.isEmpty())
        assertEquals(ScanMode.RECONCILE, Doubles.modes.first())
    }

    @Test
    fun enable_runs_full_until_the_initial_scan_is_done() {
        AppScanScheduler.enable(context, initialScanDone = false)

        awaitWork(AppScanScheduler.FULL_WORK, ::finished)
        assertTrue(ScanMode.FULL in Doubles.modes)
        assertTrue(work.getWorkInfosForUniqueWork(AppScanScheduler.RECONCILE_WORK).get().isEmpty())
        val periodic = work.getWorkInfosForUniqueWork(AppScanScheduler.PERIODIC_WORK).get().single()
        assertEquals(15L * 60 * 1000, periodic.periodicityInfo?.repeatIntervalMillis)
    }

    @Test
    fun pause_cancels_full_work_and_resume_requeues() {
        Doubles.gate = CompletableDeferred()
        AppScanScheduler.scanNow(context)
        awaitWork(AppScanScheduler.FULL_WORK) { it.state == WorkInfo.State.RUNNING && ScanMode.FULL in Doubles.modes }

        AppScanScheduler.pause(context)

        assertEquals(WorkInfo.State.CANCELLED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)
        awaitCondition { ScanMode.FULL in Doubles.cancelled }

        Doubles.gate = null
        AppScanScheduler.scanNow(context) // «Reanudar»
        assertEquals(WorkInfo.State.SUCCEEDED, awaitWork(AppScanScheduler.FULL_WORK, ::finished).state)
        assertEquals(listOf(ScanMode.FULL, ScanMode.FULL), Doubles.modes)
    }

    @Test
    fun disable_cancels_all_work() {
        Doubles.gate = CompletableDeferred()
        AppScanScheduler.enable(context, initialScanDone = false)
        AppScanScheduler.reconcileSoon(context)
        awaitWork(AppScanScheduler.FULL_WORK) { it.state == WorkInfo.State.RUNNING }

        AppScanScheduler.disable(context)

        val names = listOf(AppScanScheduler.PERIODIC_WORK, AppScanScheduler.FULL_WORK, AppScanScheduler.RECONCILE_WORK)
        for (name in names) {
            assertEquals(name, WorkInfo.State.CANCELLED, awaitWork(name, ::finished).state)
        }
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
            val settings = MutableStateFlow(Settings())
            val cursor = MemoryCursor()
            val calls = mutableListOf<String>()
            backgroundScope.launch {
                followAppScanSetting(settings, cursor, { done -> calls += "enable($done)" }, { calls += "disable" })
            }
            runCurrent()
            settings.value = Settings(appScanEnabled = true)
            runCurrent()
            settings.value = Settings(appScanEnabled = true, scanSystemApps = true) // not this setting: nothing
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
                listOf("disable", "enable(false)", "disable", "enable(true)", "disable", "enable(false)"),
                calls,
            )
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
    }
}
