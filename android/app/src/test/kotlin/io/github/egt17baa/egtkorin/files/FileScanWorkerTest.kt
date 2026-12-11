// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Application
import android.content.Context
import android.os.Looper
import androidx.work.ListenableWorker
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import io.github.egt17baa.egtkorin.TestWorkManager
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    private fun check(
        download: File,
        granted: Boolean = true,
        crashed: Boolean = false,
        scanned: MutableList<Pair<Collection<String>, ScanCause>> = mutableListOf(),
    ): PeriodicFileCheck {
        val access = StorageAccess { granted }
        return PeriodicFileCheck(
            checkAccess = { granted },
            recovery = { offers ->
                RecoveryScan(
                    roots = { listOf(WatchedRoot(download, 2)) },
                    results = FakeFileScanDao(Cutter()),
                    queue = offers,
                    access = access,
                    stamp = { f -> if (f.isFile) FileStamp(f.length(), f.lastModified()) else null },
                )
            },
        ) { paths, cause ->
            scanned += paths.toList() to cause
            PassResult(examined = paths.size, written = paths.size, found = 0, stoppedForCrashes = crashed)
        }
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

    @Volatile var finished = true

    fun reset() {
        modes.clear()
        calls.set(0)
        finished = true
    }

    class Factory : WorkerFactory() {
        override fun createWorker(
            appContext: Context,
            workerClassName: String,
            workerParameters: WorkerParameters,
        ): ListenableWorker? =
            if (workerClassName == FileScanWorker::class.java.name) {
                FileScanWorker(appContext, workerParameters) { mode ->
                    modes += mode
                    calls.incrementAndGet()
                    finished
                }
            } else {
                null
            }
    }
}
