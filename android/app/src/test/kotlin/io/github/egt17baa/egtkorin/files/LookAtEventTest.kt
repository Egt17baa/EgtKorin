// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import io.github.egt17baa.egtkorin.TestHooks
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Director decisions-7 §25.3.1 and .6: at an event the watch looks nothing up. A folder is told by the event's
 * `IN_ISDIR` bit; a file's `CREATE` only tells the debouncer when it was first seen ([FileWatcher]'s `onCreated`); its
 * `CLOSE_WRITE` or `MOVED_TO` hands it on as before; the debug trace of the event carries no `stat` either.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LookAtEventTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        Stoppable {}
    }

    /** Every lookup the watcher made through its seam, in order. */
    private val looked = mutableListOf<File>()
    private val created = mutableListOf<File>()
    private val closed = mutableListOf<File>()
    private val deleted = mutableListOf<File>()

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private fun watcher() =
        FileWatcher(
            listOf(WatchedRoot(download, 2)),
            factory,
            onPath = { closed += it },
            access = StorageAccess { true },
            looks = quietLooks(),
            onCreated = { created += it },
            onDeleted = { deleted += it },
            typeOf = { f ->
                looked += f
                FileStamps.entry(f)
            },
            isFolder = { f ->
                looked += f
                f.isDirectory
            },
        )

    private fun event(
        mask: Int,
        name: String,
    ) = observers.getValue(download).invoke(mask, name)

    @Test
    fun a_file_event_looks_nothing_up() {
        val w = watcher()
        w.start()
        looked.clear()
        val f = File(download, "f.bin").apply { writeText("x") }
        val g = File(download, "g.bin").apply { writeText("y") }

        event(FileObserver.CREATE, f.name)
        event(FileObserver.MODIFY, f.name)
        event(FileObserver.CLOSE_WRITE, f.name)
        event(FileObserver.MOVED_TO, g.name)
        event(FileObserver.DELETE, f.name)
        event(FileObserver.MOVED_FROM, g.name)

        assertEquals("looked up at an event", emptyList<File>(), looked)
        assertEquals(listOf(f), created)
        assertEquals(listOf(f, g), closed)
    }

    @Test
    fun a_folder_is_told_by_the_in_isdir_bit_alone() {
        val w = watcher()
        w.start()
        looked.clear()
        val a = File(download, "a").apply { mkdir() }
        val b = File(download, "b").apply { mkdir() }

        event(FileObserver.CREATE or FileWatcher.IN_ISDIR, a.name)
        // A folder whose event has no IN_ISDIR is taken for a file: never looked up to be told apart.
        event(FileObserver.CREATE, b.name)

        assertTrue("a watched: ${w.live.value.watched}", a in w.live.value.watched)
        assertFalse(b in w.live.value.watched)
        assertEquals(listOf(b), created)
        assertFalse("b looked up at its event: $looked", b in looked)
    }

    @Test
    fun the_event_trace_carries_no_stat() {
        val w = watcher()
        w.start()
        val f = File(download, "t.bin").apply { writeText("x") }

        event(FileObserver.CREATE, f.name)

        assertTrue(TestHooks.traced("rt8 ev mask=100 dir=false path=${f.path}"))
    }

    /** §26.2: a file's DELETE and MOVED_FROM tell the debouncer it went (the kernel's word); a folder's do not. */
    @Test
    fun a_file_delete_or_move_away_is_told_without_a_lookup() {
        val w = watcher()
        w.start()
        looked.clear()

        event(FileObserver.DELETE, "a.bin")
        event(FileObserver.MOVED_FROM, "b.bin")
        event(FileObserver.DELETE or FileWatcher.IN_ISDIR, "sub")

        assertEquals(listOf(File(download, "a.bin"), File(download, "b.bin")), deleted)
        assertEquals(emptyList<File>(), looked)
    }
}
