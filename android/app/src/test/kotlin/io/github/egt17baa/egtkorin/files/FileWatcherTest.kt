// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import org.junit.Assert.assertEquals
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

/** Task 18: the watchers of Downloads, their debouncing, and the MediaStore trigger (spec Plan 5b §5.4). */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileWatcherTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private var granted = true

    /** Every watched folder and its callback, as the fake factory registered them. */
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val stopped = mutableListOf<File>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        Stoppable { stopped += dir }
    }

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private fun watcher(
        onPath: (File) -> Unit,
        depth: Int = 2,
    ) = FileWatcher(listOf(WatchedRoot(download, depth)), factory, onPath, StorageAccess { granted })

    private fun event(
        dir: File,
        mask: Int,
        name: String,
    ) = observers.getValue(dir).invoke(mask, name)

    @Test
    fun close_write_and_moved_to_queue_once() {
        val scope = TestScope()
        val offered = mutableListOf<File>()
        val debouncer =
            Debouncer(scope, stamp = { FileIdentity(1, 1, it.length(), it.lastModified()) }, emit = { offered += it })
        val w = watcher(debouncer::touch)
        w.start()
        val f = File(download, "a.pdf").apply { writeText("pdf") }
        val g = File(download, "b.apk").apply { writeText("apk") }

        event(download, FileObserver.CLOSE_WRITE, f.name)
        event(download, FileObserver.CLOSE_WRITE, f.name)
        event(download, FileObserver.MOVED_TO, f.name)
        event(download, FileObserver.MOVED_TO, g.name)
        // Neither a modify nor an open is a trigger, and a temporary name is still the queue's to skip.
        event(download, FileObserver.MODIFY, "c.bin")
        event(download, FileObserver.OPEN, "c.bin")
        scope.advanceUntilIdle()

        assertEquals(listOf(f, g), offered)
    }

    @Test
    fun new_subdirectory_watched_up_to_depth_2() {
        val w = watcher({})
        val coverage = w.start()
        assertEquals(listOf(download), coverage.watched)

        val a = File(download, "a").apply { mkdir() }
        event(download, FileObserver.CREATE, "a")
        val b = File(a, "b").apply { mkdir() }
        event(a, FileObserver.CREATE, "b")
        File(b, "c").mkdir()
        event(b, FileObserver.CREATE, "c")
        // A file created (not a folder) adds no watch.
        File(download, "f.txt").writeText("x")
        event(download, FileObserver.CREATE, "f.txt")

        assertEquals(listOf(download, a, b), observers.keys.toList())
        w.stop()
        assertEquals(listOf(download, a, b), stopped)
    }

    @Test
    fun folder_moved_in_is_watched_and_its_files_handed_on() {
        val offered = mutableListOf<File>()
        val w = watcher({ offered += it })
        w.start()
        val moved = File(download, "Telegram").apply { mkdir() }
        val inside = File(moved, "doc.pdf").apply { writeText("pdf") }

        event(download, FileObserver.MOVED_TO, "Telegram")

        assertEquals(listOf(download, moved), observers.keys.toList())
        assertEquals(listOf(inside), offered)
    }

    /**
     * Audit D-2 (c): a folder moved in is listed off the observers' shared thread (handed to [FileWatcher]'s
     * `handOff`), and at most [FileWatcher.MAX_HAND_ON] of its files are handed on; the rest are left to a recovery.
     */
    @Test
    fun moved_folder_is_handed_on_off_the_observer_thread_and_bounded() {
        val offered = mutableListOf<File>()
        val later = mutableListOf<() -> Unit>()
        var overflows = 0
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                { offered += it },
                StorageAccess { granted },
                handOff = { later += it },
                onOverflow = { overflows++ },
            )
        w.start()
        val moved = File(download, "flood").apply { mkdir() }
        repeat(FileWatcher.MAX_HAND_ON + 10) { File(moved, "f$it.txt").writeText("x") }

        event(download, FileObserver.MOVED_TO, "flood")

        assertTrue("listed on the observer thread", offered.isEmpty())
        later.toList().forEach { it() }
        assertEquals(FileWatcher.MAX_HAND_ON, offered.size)
        assertEquals(1, overflows)
        assertTrue(moved in w.coverage().watched)
    }

    @Test
    fun over_64_dirs_go_to_overflow() {
        val dirs = (1..70).map { File(download, "d%02d".format(it)).apply { mkdir() } }
        val w = watcher({})

        val coverage = w.start()

        assertEquals(WatchedFolders.MAX_DIRS, coverage.watched.size)
        assertEquals(download, coverage.watched.first())
        assertEquals(dirs.drop(WatchedFolders.MAX_DIRS - 1), coverage.overflow)
        assertEquals(coverage.watched, observers.keys.toList())
        // A folder created once the limit is reached goes to the overflow too.
        File(download, "late").mkdir()
        event(download, FileObserver.CREATE, "late")
        assertEquals(WatchedFolders.MAX_DIRS, observers.size)
        assertTrue(File(download, "late") in w.coverage().overflow)
    }

    @Test
    fun no_access_watches_nothing() {
        granted = false

        val coverage = watcher({}).start()

        assertTrue(coverage.watched.isEmpty())
        assertTrue(observers.isEmpty())
    }

    @Test
    fun content_observer_change_triggers_recovery_of_downloads() {
        val resolver = RuntimeEnvironment.getApplication().contentResolver
        var recoveries = 0
        val observer = DownloadsObserver(resolver, Handler(Looper.getMainLooper())) { recoveries++ }
        observer.register()

        resolver.notifyChange(MediaStore.Downloads.EXTERNAL_CONTENT_URI, null)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(1, recoveries)

        observer.unregister()
        resolver.notifyChange(MediaStore.Downloads.EXTERNAL_CONTENT_URI, null)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(1, recoveries)
    }

    @Test
    fun observer_callback_exceptions_are_contained() {
        // A watcher's callback that fails is logged; the next event still arrives.
        val seen = mutableListOf<File>()
        var fail = true
        val w =
            watcher({
                if (fail) {
                    fail = false
                    error("queue broken")
                }
                seen += it
            })
        w.start()
        event(download, FileObserver.CLOSE_WRITE, "a.pdf")
        event(download, FileObserver.CLOSE_WRITE, "b.pdf")
        event(download, FileObserver.CLOSE_WRITE, null.orEmpty())
        observers.getValue(download).invoke(FileObserver.CLOSE_WRITE, null)
        assertEquals(listOf(File(download, "b.pdf")), seen)

        // The MediaStore trigger and the debouncer's emit and stamp contain theirs too.
        val resolver = RuntimeEnvironment.getApplication().contentResolver
        DownloadsObserver(resolver, Handler(Looper.getMainLooper())) { error("recovery broken") }.register()
        resolver.notifyChange(MediaStore.Downloads.EXTERNAL_CONTENT_URI, null)
        shadowOf(Looper.getMainLooper()).idle()
        val scope = TestScope()
        Debouncer(scope, stamp = { error("stat broken") }, emit = { error("never") }).touch(File(download, "x"))
        val stable = FileIdentity(1, 1, 1, 1)
        Debouncer(scope, stamp = { stable }, emit = { error("queue broken") }).touch(File(download, "y"))
        scope.advanceUntilIdle()
        scope.runCurrent()
    }
}
