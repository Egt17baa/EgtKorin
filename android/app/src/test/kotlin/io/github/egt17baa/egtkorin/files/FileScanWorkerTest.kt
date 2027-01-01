// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Looper
import androidx.work.ForegroundInfo
import androidx.work.ListenableWorker
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.TestWorkManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.util.Collections
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** The 15-minute check, `files-periodic` [S12] (spec Plan 5b §5.4; Task 19). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileScanWorkerTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val context: Application = RuntimeEnvironment.getApplication()
    private val work: WorkManager get() = WorkManager.getInstance(context)

    @Before
    fun setUp() {
        FileWorkerDouble.reset()
        TestWorkManager.ensure(context, FileWorkerDouble.Factory())
        work.cancelAllWork().result.get()
        work.pruneWork().result.get()
    }

    /** Roots the next checks list besides `Download`. */
    private var extraRoots = emptyList<WatchedRoot>()

    @Suppress("LongParameterList") // Each input of the check, defaulted.
    private fun check(
        download: File,
        granted: Boolean = true,
        crashed: Boolean = false,
        scanned: MutableList<Pair<Collection<String>, ScanCause>> = mutableListOf(),
        ran: () -> Unit = {},
        passRan: Boolean = true,
    ): PeriodicFileCheck {
        val access = StorageAccess { granted }
        return PeriodicFileCheck(
            checkAccess = { granted },
            recovery = { offers ->
                RecoveryScan(
                    roots = { listOf(WatchedRoot(download, 2)) + extraRoots },
                    results = FakeFileScanDao(Cutter()),
                    restored = FakeRestoredFileDao(Cutter()),
                    queue = offers,
                    access = access,
                    stamp = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null },
                    looks = quietLooks(),
                )
            },
            ran = ran,
        ) { paths, cause ->
            scanned += paths.toList() to cause
            if (passRan) {
                PassResult(examined = paths.size, written = paths.size, found = 0, stoppedForCrashes = crashed)
            } else {
                PassResult(examined = 0, written = 0, found = 0, stoppedForCrashes = false, ran = false)
            }
        }
    }

    /** Audit C-4: a run is recorded only when the check ran to its end, never without access nor when it stopped. */
    @Test
    fun periodic_check_records_only_a_run_that_ended() {
        val download = tmp.newFolder("Download")
        var runs = 0
        assertTrue(runBlocking { check(download, ran = { runs++ }).run() })
        assertEquals(1, runs)
        assertTrue(runBlocking { check(download, granted = false, ran = { runs++ }).run() })
        assertFalse(runBlocking { check(download, crashed = true, ran = { runs++ }).run() })
        assertEquals(1, runs)
    }

    /**
     * Review I-3 (Invariant 1, «done»): a check whose recovery could not list a folder (`unread`) read less than the
     * watched folders, so it is not recorded as run (no «cada 15 minutos» on it) and is retried.
     */
    @Test
    fun periodic_check_that_could_not_list_a_folder_is_not_recorded() {
        val download = tmp.newFolder("Download")
        val unlistable = File(tmp.root, "not-a-folder").apply { writeText("x") }
        var runs = 0
        extraRoots = listOf(WatchedRoot(unlistable, 0))
        assertFalse(runBlocking { check(download, ran = { runs++ }).run() })
        assertEquals(0, runs)
    }

    /**
     * Review I-1 of lane 2 (Invariant 1): the access read granted, the recovery listed new files, and
     * then the queue could not run the pass (the access unreadable at that moment). That is not «ran, 0 files»: the
     * check is not recorded as run (no stamp for the Files card) and is retried, so its recovery offers them again.
     */
    @Test
    fun periodic_check_whose_pass_did_not_run_is_not_recorded_and_is_retried() {
        val download = tmp.newFolder("Download")
        File(download, "new.apk").writeText("taken, then not scanned")
        val scanned = mutableListOf<Pair<Collection<String>, ScanCause>>()
        var runs = 0
        assertFalse(runBlocking { check(download, scanned = scanned, ran = { runs++ }, passRan = false).run() })
        assertEquals(0, runs)
        assertEquals(1, scanned.single().first.size)
    }

    @Test
    fun periodic_worker_runs_recovery_scan() {
        val download = tmp.newFolder("Download")
        val a = File(download, "a.apk").apply { writeText("a") }
        val b = File(File(download, "sub").apply { mkdirs() }, "b.zip").apply { writeText("b") }
        val scanned = mutableListOf<Pair<Collection<String>, ScanCause>>()
        // The recovery scan lists the watched folders and its paths are scanned as one pass.
        assertTrue(runBlocking { check(download, scanned = scanned).run() })
        assertEquals(1, scanned.size)
        assertEquals(setOf(a.path, b.path), scanned.single().first.toSet())
        assertEquals(ScanCause.PERIODIC, scanned.single().second)
        // Without access nothing is read; a pass stopped for the analyzer's deaths did not finish.
        val none = mutableListOf<Pair<Collection<String>, ScanCause>>()
        assertTrue(runBlocking { check(download, granted = false, scanned = none).run() })
        assertTrue(none.isEmpty())
        assertFalse(runBlocking { check(download, crashed = true).run() })

        // The worker: `files-periodic`'s mode reaches the run, and its answer the result.
        assertEquals(WorkInfo.State.SUCCEEDED, runWorker(FileScanMode.PERIODIC.name))
        assertEquals(listOf(FileScanMode.PERIODIC), FileWorkerDouble.modes)
        FileWorkerDouble.finished = false
        assertEquals(WorkInfo.State.ENQUEUED, runWorker(FileScanMode.PERIODIC.name)) // retried
        assertEquals(WorkInfo.State.FAILED, runWorker("WEEKLY_UNKNOWN"))
    }

    @Test
    fun weekly_work_requires_charging_and_idle() {
        FileScanScheduler.enableWeekly(context)
        val weekly = work.getWorkInfosForUniqueWork(FileScanScheduler.WEEKLY_WORK).get().single()
        assertTrue(weekly.constraints.requiresCharging())
        assertTrue(weekly.constraints.requiresDeviceIdle())
        assertEquals(TimeUnit.DAYS.toMillis(7), weekly.periodicityInfo!!.repeatIntervalMillis)
        // Never on battery: Robolectric's phone is neither charging nor idle, so it waits.
        assertEquals(WorkInfo.State.ENQUEUED, weekly.state)
        // Enabled again (each decision of the watch): the one enqueued is kept.
        FileScanScheduler.enableWeekly(context)
        assertEquals(
            weekly.id,
            work
                .getWorkInfosForUniqueWork(FileScanScheduler.WEEKLY_WORK)
                .get()
                .single()
                .id,
        )
        assertTrue(FileWorkerDouble.modes.isEmpty())
        // The module off or no access: no file work of any kind.
        FileScanScheduler.enablePeriodic(context)
        FileScanScheduler.disable(context)
        for (name in listOf(FileScanScheduler.PERIODIC_WORK, FileScanScheduler.WEEKLY_WORK)) {
            assertTrue(work.getWorkInfosForUniqueWork(name).get().all { it.state == WorkInfo.State.CANCELLED })
        }
    }

    /** The pass brought forward waits for charging and idle, once, and goes with the module. */
    @Test
    fun catch_up_work_is_one_pass_at_the_next_charging_and_idle_window() {
        FileScanScheduler.catchUp(context)
        val catchUp = work.getWorkInfosForUniqueWork(FileScanScheduler.CATCH_UP_WORK).get().single()
        assertTrue(catchUp.constraints.requiresCharging())
        assertTrue(catchUp.constraints.requiresDeviceIdle())
        assertNull("once, not periodic", catchUp.periodicityInfo)
        assertEquals(WorkInfo.State.ENQUEUED, catchUp.state)
        FileScanScheduler.catchUp(context)
        assertEquals(
            catchUp.id,
            work
                .getWorkInfosForUniqueWork(FileScanScheduler.CATCH_UP_WORK)
                .get()
                .single()
                .id,
        )
        FileScanScheduler.disable(context)
        val infos = work.getWorkInfosForUniqueWork(FileScanScheduler.CATCH_UP_WORK).get()
        assertTrue(infos.all { it.state == WorkInfo.State.CANCELLED })
        assertEquals(WorkInfo.State.SUCCEEDED, runWorker(FileScanMode.CATCH_UP.name))
        assertEquals(listOf(FileScanMode.CATCH_UP), FileWorkerDouble.modes)
        assertTrue("never in the foreground", FileWorkerDouble.foregrounds.isEmpty())
    }

    /** The large files: with the phone charging and idle; charging alone is asked for apart, and decided later. */
    @Test
    fun the_large_files_wait_for_the_charger() {
        FileScanScheduler.enableLarge(context)
        val works = listOf(FileScanScheduler.LARGE_WORK to true, FileScanScheduler.LARGE_CHARGING_WORK to false)
        for ((name, idle) in works) {
            val info = work.getWorkInfosForUniqueWork(name).get().single()
            assertTrue(name, info.constraints.requiresCharging())
            assertEquals(name, idle, info.constraints.requiresDeviceIdle())
            assertEquals(name, WorkInfo.State.ENQUEUED, info.state)
        }
        FileScanScheduler.disable(context)
        for ((name, _) in works) {
            val infos = work.getWorkInfosForUniqueWork(name).get()
            assertTrue(name, infos.all { it.state == WorkInfo.State.CANCELLED })
        }
        assertEquals(WorkInfo.State.SUCCEEDED, runWorker(FileScanMode.LARGE.name))
        assertEquals(WorkInfo.State.SUCCEEDED, runWorker(FileScanMode.LARGE_CHARGING.name))
        assertTrue("never in the foreground", FileWorkerDouble.foregrounds.isEmpty())
    }

    @Test
    fun weekly_without_findings_posts_nothing() {
        FileWorkerDouble.steps = listOf(1, 2, 3)
        assertEquals(WorkInfo.State.SUCCEEDED, runWorker(FileScanMode.WEEKLY.name))
        assertEquals(listOf(FileScanMode.WEEKLY), FileWorkerDouble.modes)
        // Never in the foreground, and nothing of its own: only what it finds is alerted, by the file queue.
        assertTrue(FileWorkerDouble.foregrounds.isEmpty())
        assertTrue(shadowOf(context.getSystemService(NotificationManager::class.java)).allNotifications.isEmpty())
    }

    @Test
    fun manual_runs_foreground_with_progress_and_cancels() {
        FileWorkerDouble.steps = listOf(5, 12)
        FileWorkerDouble.gate = CompletableDeferred()
        FileScanScheduler.scanNow(context)
        awaitFull { FileWorkerDouble.foregrounds.size >= 2 && FileWorkerDouble.progressShown(12) }
        assertEquals(listOf(FileScanMode.MANUAL), FileWorkerDouble.modes)
        // «Análisis completo» again while it runs: the running one is kept.
        FileScanScheduler.scanNow(context)
        assertEquals(1, work.getWorkInfosForUniqueWork(FileScanScheduler.FULL_WORK).get().size)

        for (foreground in FileWorkerDouble.foregrounds) {
            assertEquals(FileScanWorker.NOTIFICATION_ID, foreground.notificationId)
            assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE, foreground.foregroundServiceType)
            val n = foreground.notification
            assertEquals(FileScanWorker.CHANNEL, n.channelId)
            assertEquals(Notification.CATEGORY_PROGRESS, n.category)
            assertTrue(n.flags and Notification.FLAG_ONGOING_EVENT != 0)
            assertEquals("Examining your files", n.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
            assertEquals(
                "Cancel",
                n.actions
                    .single()
                    .title
                    .toString(),
            )
            assertNotNull(n.contentIntent)
        }
        assertEquals("0 files examined", FileWorkerDouble.foregrounds.first().text())
        val manager = context.getSystemService(NotificationManager::class.java)
        val channel = manager.getNotificationChannel(FileScanWorker.CHANNEL)
        assertEquals(NotificationManager.IMPORTANCE_LOW, channel.importance)
        assertEquals("Full file scan", channel.name.toString())

        // «Cancelar» cancels the work through WorkManager: the run is stopped between files.
        FileScanScheduler.cancelFull(context)
        awaitFull { it.state == WorkInfo.State.CANCELLED && FileWorkerDouble.cancelled.isNotEmpty() }
        assertEquals(listOf(FileScanMode.MANUAL), FileWorkerDouble.cancelled.toList())
    }

    /** «Mirar ahora»: in the foreground with a channel of its own, a count only once there is one, and never a name. */
    @Test
    fun the_look_asked_for_runs_in_the_foreground_and_is_cancelled() {
        FileWorkerDouble.steps = listOf(0, 12)
        FileWorkerDouble.gate = CompletableDeferred()
        FileScanScheduler.look(context)
        val inside = "12 files inside examined"
        await(FileScanScheduler.LOOK_WORK) { FileWorkerDouble.foregrounds.any { it.text() == inside } }
        assertEquals(listOf(FileScanMode.LOOK), FileWorkerDouble.modes)
        for (foreground in FileWorkerDouble.foregrounds) {
            assertEquals(FileScanWorker.LOOK_NOTIFICATION_ID, foreground.notificationId)
            val n = foreground.notification
            assertEquals(FileScanWorker.LOOK_CHANNEL, n.channelId)
            assertEquals("Looking inside a large file", n.extras.getCharSequence(Notification.EXTRA_TITLE).toString())
            assertTrue(foreground.text(), foreground.text() in setOf("null", inside))
            assertEquals("Cancel", "${n.actions.single().title}")
        }
        val channel =
            context
                .getSystemService(NotificationManager::class.java)
                .getNotificationChannel(FileScanWorker.LOOK_CHANNEL)
        assertEquals(NotificationManager.IMPORTANCE_LOW, channel.importance)
        assertEquals("Large files", channel.name.toString())

        FileScanScheduler.cancelLook(context)
        await(FileScanScheduler.LOOK_WORK) { it.state == WorkInfo.State.CANCELLED && FileWorkerDouble.told.get() > 0 }
        assertEquals(listOf(FileScanMode.LOOK), FileWorkerDouble.cancelled.toList())

        // It may be of a picked file, which does not need the module.
        FileWorkerDouble.gate = CompletableDeferred()
        FileScanScheduler.look(context)
        FileScanScheduler.disable(context)
        await(FileScanScheduler.LOOK_WORK) { it.state == WorkInfo.State.RUNNING && FileWorkerDouble.calls.get() == 2 }

        // Ended here: a run left behind would still be reporting in the next test.
        FileScanScheduler.cancelLook(context)
        await(FileScanScheduler.LOOK_WORK) { it.state == WorkInfo.State.CANCELLED && FileWorkerDouble.told.get() == 2 }
    }

    @Test
    fun foreground_refused_manual_continues() {
        FileWorkerDouble.foregroundError = IllegalStateException("ForegroundServiceStartNotAllowedException")
        FileWorkerDouble.steps = listOf(1, 2)
        assertEquals(WorkInfo.State.SUCCEEDED, runWorker(FileScanMode.MANUAL.name))
        assertEquals(listOf(FileScanMode.MANUAL), FileWorkerDouble.modes)
        assertTrue(FileWorkerDouble.foregrounds.isEmpty())
    }

    private fun ForegroundInfo.text() = notification.extras.getCharSequence(Notification.EXTRA_TEXT).toString()

    private fun FileWorkerDouble.progressShown(count: Int) =
        foregrounds.any {
            it.text() ==
                "$count ${if (count == 1) "file" else "files"} examined"
        }

    /** Waits until [done] holds for `files-full`'s latest request (the main looper runs `startWork`). */
    private fun awaitFull(done: (WorkInfo) -> Boolean) = await(FileScanScheduler.FULL_WORK, done)

    private fun await(
        name: String,
        done: (WorkInfo) -> Boolean,
    ) {
        repeat(POLLS) {
            shadowOf(Looper.getMainLooper()).idle()
            val info = work.getWorkInfosForUniqueWork(name).get().lastOrNull()
            if (info != null && done(info)) return
            Thread.sleep(POLL_MS)
        }
        val infos = work.getWorkInfosForUniqueWork(name).get()
        throw AssertionError("$name never got there: $infos")
    }

    /** Runs one [FileScanWorker] with [mode] and waits until it left RUNNING. */
    private fun runWorker(mode: String): WorkInfo.State {
        work.cancelAllWork().result.get()
        work.pruneWork().result.get()
        FileWorkerDouble.calls.set(0)
        val request =
            OneTimeWorkRequestBuilder<FileScanWorker>()
                .setInputData(workDataOf(FileScanWorker.KEY_MODE to mode))
                .build()
        work.enqueue(request).result.get()
        var state: WorkInfo.State? = null
        repeat(POLLS) {
            shadowOf(Looper.getMainLooper()).idle() // the worker's start and its result pass through the main thread
            state = work.getWorkInfoById(request.id).get()?.state
            // A retried run goes back to ENQUEUED with a backoff: it ran once.
            val ran = FileWorkerDouble.calls.get() > 0 || state == WorkInfo.State.FAILED
            if (state?.isFinished == true || (state == WorkInfo.State.ENQUEUED && ran)) return state!!
            Thread.sleep(POLL_MS)
        }
        return state!!
    }

    private companion object {
        const val POLLS = 100
        const val POLL_MS = 50L
    }
}

/**
 * The one [FileScanWorker] double of the Robolectric tests: WorkManager's factory is shared by the whole test JVM
 * ([TestWorkManager]), so every test class that enqueues file work uses this one, and resets it.
 */
internal object FileWorkerDouble {
    val modes: MutableList<FileScanMode> = Collections.synchronizedList(mutableListOf())
    val calls = AtomicInteger()
    val foregrounds: MutableList<ForegroundInfo> = Collections.synchronizedList(mutableListOf())
    val cancelled: MutableList<FileScanMode> = Collections.synchronizedList(mutableListOf())
    val progress = MutableStateFlow(0)

    /** How many runs were told that they had been cancelled. */
    val told = AtomicInteger()

    @Volatile var finished = true

    /** Thrown by every foreground call (Android refuses it). */
    @Volatile var foregroundError: Exception? = null

    /** When set, every run waits for it (so a test can cancel the work while it runs). */
    @Volatile var gate: CompletableDeferred<Unit>? = null

    /** Counts the run publishes, one every few milliseconds, before the gate. */
    @Volatile var steps: List<Int> = emptyList()

    fun reset() {
        modes.clear()
        calls.set(0)
        foregrounds.clear()
        cancelled.clear()
        progress.value = 0
        told.set(0)
        finished = true
        foregroundError = null
        gate?.complete(Unit)
        gate = null
        steps = emptyList()
    }

    fun run(): FileScanRun =
        FileScanRun(
            run = { mode ->
                modes += mode
                calls.incrementAndGet()
                for (step in steps) {
                    progress.value = step
                    delay(STEP_MS)
                }
                try {
                    gate?.await()
                } catch (e: CancellationException) {
                    cancelled += mode
                    throw e
                }
                finished
            },
            progress = progress,
            foreground = { info ->
                foregroundError?.let { throw it }
                foregrounds += info
            },
            notificationIntervalMs = 0,
            cancelled = { told.incrementAndGet() },
        )

    private const val STEP_MS = 20L

    class Factory : WorkerFactory() {
        override fun createWorker(
            appContext: Context,
            workerClassName: String,
            workerParameters: WorkerParameters,
        ): ListenableWorker? =
            if (workerClassName == FileScanWorker::class.java.name) {
                FileScanWorker(appContext, workerParameters) { run() }
            } else {
                null
            }
    }
}
