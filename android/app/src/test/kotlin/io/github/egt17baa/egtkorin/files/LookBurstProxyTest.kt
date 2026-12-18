// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * The JVM proxy of director decisions-7 §25.4's T1 and T2 (the device test is the proof; this one runs on every
 * build). Shared storage is modelled as Step 0 measured it (row8-report.md «Step 0 results»): after a lookup of a file
 * by path between another app's create and its first write, the model's size through the mount stays 0 while the
 * bytes are whole below («stuck»). A burst of writers, each
 * pausing 0, 1 ms, 10 ms, 100 ms, 1 s or just under X between create and first write, goes to the host as the app wires
 * it, under three configurations (`FileObserver` alone, the MediaStore trigger alone, events lost so only walks look).
 * Every lookup the watch makes (an entry's type, a stamp, a scan when offered) is put to the model: 0 stuck files and
 * every file offered after its close. Putting back the lookup at the event (`isFolder(target)` in
 * `FileWatcher.onEvent`) turns it red.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LookBurstProxyTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private enum class Config { FILE_OBSERVER, MEDIA_STORE, WALKS }

    /** One writer's file in the model: created, first written, closed (virtual ms); stuck once looked up between. */
    private class Written(
        val file: File,
        val ino: Long,
        val createdAt: Long,
        val firstWriteAt: Long,
        val closedAt: Long,
    ) {
        var stuck = false
    }

    private val model = HashMap<String, Written>()
    private var lastCreate = 0L
    private val lookups = mutableListOf<String>()

    /** A lookup of [f] at [now]: one between the create and the first write marks the model's file stuck. */
    private fun look(
        f: File,
        now: Long,
    ): Written? {
        val w = model[f.path] ?: return null
        lookups += f.name
        if (now >= w.createdAt && now < w.firstWriteAt) w.stuck = true
        return w
    }

    @Suppress("ReturnCount") // Not in the model, not created yet, or its stamp.
    private fun stampOf(
        f: File,
        now: Long,
    ): FileIdentity? {
        val w = look(f, now) ?: return if (f.isFile) FakeQuarantineFs.identityOf(f) else null
        if (now < w.createdAt) return null
        val size = if (w.stuck || now < w.firstWriteAt) 0L else CONTENT
        val mtime = if (w.stuck) w.createdAt else minOf(now, w.closedAt)
        return FileIdentity(dev = 1, ino = w.ino, size = size, mtimeMs = mtime)
    }

    @Suppress("LongMethod") // One burst: the model, the host as wired, the writers, the trigger, the verdict.
    private fun TestScope.burst(config: Config) {
        val download = tmp.newFolder("Download-$config")
        val observers = mutableMapOf<File, (Int, String?) -> Unit>()
        val offered = mutableMapOf<String, Long>()
        val looks =
            LookGate(
                xMs = LookGate.X_MS,
                elapsedMs = { testScheduler.currentTime },
                wallMs = { BASE + testScheduler.currentTime },
                folderMtimeMs = { BASE + lastCreate },
            )
        val scope =
            CoroutineScope(backgroundScope.coroutineContext + SupervisorJob(backgroundScope.coroutineContext[Job]))
        val access = StorageAccess { true }
        val host =
            FileWatchHost.create(
                roots = listOf(WatchedRoot(download, 2)),
                access = access,
                queue = { path ->
                    // The queue opens what it is offered: a lookup too.
                    look(File(path), testScheduler.currentTime)
                    offered[path] = testScheduler.currentTime
                    true
                },
                recovery = { offers ->
                    RecoveryScan(
                        roots = { listOf(WatchedRoot(download, 2)) },
                        results = FakeFileScanDao(Cutter()),
                        restored = FakeRestoredFileDao(Cutter()),
                        queue = offers,
                        access = access,
                        stamp = { stampOf(it, testScheduler.currentTime) },
                        entry = { f ->
                            look(f, testScheduler.currentTime)
                            FileStamps.entry(f)
                        },
                        looks = looks,
                    )
                },
                resolver = RuntimeEnvironment.getApplication().contentResolver,
                handler = Handler(Looper.getMainLooper()),
                parent = scope,
                observerFactory = { dir, onEvent ->
                    observers[dir] = onEvent
                    Stoppable {}
                },
                stamp = { stampOf(it, testScheduler.currentTime) },
                quietMs = LookGate.X_MS,
                fileObserver = config == Config.FILE_OBSERVER,
                mediaStore = config == Config.MEDIA_STORE,
                elapsedMs = { testScheduler.currentTime },
                looks = looks,
                typeOf = { f ->
                    look(f, testScheduler.currentTime)
                    FileStamps.entry(f)
                },
                isFolder = { f ->
                    look(f, testScheduler.currentTime)
                    f.isDirectory
                },
            )
        host.start()
        advanceTimeBy(START_MS)
        runCurrent()
        val start = testScheduler.currentTime
        for (i in 0 until FILES) {
            val pause = PAUSES[i % PAUSES.size]
            val at = start + i * SPACING_MS
            val w = Written(File(download, "f$i.bin"), ino = 1_000L + i, at, at + pause, at + pause + WRITE_MS)
            backgroundScope.launch {
                delay(w.createdAt - testScheduler.currentTime)
                w.file.createNewFile()
                model[w.file.path] = w
                lastCreate = testScheduler.currentTime
                observers[download]?.invoke(FileObserver.CREATE, w.file.name)
                // §33.1: the kernel raises MODIFY at the first write, as it does on the device.
                delay(w.firstWriteAt - w.createdAt)
                observers[download]?.invoke(FileObserver.MODIFY, w.file.name)
                delay(w.closedAt - w.firstWriteAt)
                observers[download]?.invoke(FileObserver.CLOSE_WRITE, w.file.name)
            }
        }
        val end = start + FILES * SPACING_MS + PAUSES.max() + WRITE_MS
        when (config) {
            Config.FILE_OBSERVER -> {}

            // MediaStore notifies while the burst goes on, then once more after it.
            Config.MEDIA_STORE -> {
                var t = start
                while (t <= end + NOTIFY_MS) {
                    val at = t
                    backgroundScope.launch {
                        delay(at - testScheduler.currentTime)
                        host.requestRecovery(FileWatchHost.CAUSE_MEDIA_STORE)
                    }
                    t += NOTIFY_MS
                }
            }

            // Every event lost: a loss at the start of the burst and one after its end, so only walks look.
            Config.WALKS -> {
                for (at in listOf(start, end)) {
                    backgroundScope.launch {
                        delay(at - testScheduler.currentTime)
                        host.loss("proxy")
                    }
                }
            }
        }
        advanceTimeBy(end - start + SETTLE_MS)
        runCurrent()

        val stuck = model.values.filter { it.stuck }.map { it.file.name }
        assertEquals(
            "$config: files whose size through the mount differs from the lower size (lookups: ${lookups.size})",
            emptyList<String>(),
            stuck,
        )
        val late = model.values.filter { (offered[it.file.path] ?: -1) < it.closedAt }.map { it.file.name }
        assertEquals("$config: files not offered after their close", emptyList<String>(), late)
        host.stop()
        scope.cancel()
    }

    @Test
    fun file_observer_alone_makes_no_file_read_empty() = runTest { burst(Config.FILE_OBSERVER) }

    @Test
    fun media_store_alone_makes_no_file_read_empty() = runTest { burst(Config.MEDIA_STORE) }

    @Test
    fun walks_alone_make_no_file_read_empty() = runTest { burst(Config.WALKS) }

    private companion object {
        const val BASE = 1_700_000_000_000L
        const val CONTENT = 32L
        const val FILES = 600
        const val SPACING_MS = 5L
        const val WRITE_MS = 2L
        const val START_MS = 12_000L
        const val NOTIFY_MS = 400L
        const val SETTLE_MS = 180_000L

        /** §25.4 T2's pauses between create and first write, up to just under X (a longer one is a stated residue). */
        val PAUSES = listOf(0L, 1L, 10L, 100L, 1_000L, LookGate.X_MS - 100)
    }
}
