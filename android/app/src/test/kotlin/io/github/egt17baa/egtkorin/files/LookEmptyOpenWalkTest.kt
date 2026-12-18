// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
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
 * Review I-1 and m-3 of the look round (the reviewer's probe, adopted), as director decisions-7 §33.1 and §32.1 now
 * say: a file whose `CREATE` was heard and that was never written, closed or not, is not looked up by the watcher's
 * walk (a refresh is the one before every recovery); what the gate knew before the watch started is forgotten; a start
 * looks each other file up once; and a move in onto the name lets it be looked up (m-2: [LookGate.event] from the
 * watcher).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LookEmptyOpenWalkTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val looked = mutableListOf<File>()
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val quiet = LookGate(xMs = 3_000, elapsedMs = { 0L }, wallMs = { 1_000_000L }, folderMtimeMs = { 0L })

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private fun watcher() =
        FileWatcher(
            listOf(WatchedRoot(download, 2)),
            { dir, callback ->
                observers[dir] = callback
                Stoppable {}
            },
            onPath = {},
            access = StorageAccess { true },
            looks = quiet,
            later = { _, block -> block() },
            typeOf = { x ->
                looked += x
                FileStamps.entry(x)
            },
            isFolder = { x ->
                looked += x
                x.isDirectory
            },
        )

    @Test
    fun a_watcher_walk_does_not_look_up_a_file_created_and_never_written() {
        val w = watcher()
        w.start()
        val held = File(download, "held.bin").apply { createNewFile() }
        checkNotNull(observers[download])(FileObserver.CREATE, held.name)
        looked.clear()
        w.refresh()

        assertEquals("looked up by the walk", 0, looked.count { it == held })
    }

    @Test
    fun an_unwritten_name_before_a_start_is_unvouched_and_not_looked_up_by_its_walk() {
        val held = File(download, "held.bin").apply { createNewFile() }
        quiet.event(held.path, LookGate.Seen.CREATED)

        val coverage = watcher().start()

        // §35.2: the start's stop is a gap; the name is unvouched, not «any other file».
        assertEquals("looked up by the start's walk", 0, looked.count { it == held })
        assertTrue(quiet.unvouched(held.path))
        assertTrue("behind while unvouched: $coverage", coverage.behind)
    }

    @Test
    fun a_watch_start_looks_each_file_up_once() {
        val plain = File(download, "plain.bin").apply { writeText("x") }
        val sub = File(download, "sub").apply { mkdir() }
        val inner = File(sub, "inner.bin").apply { writeText("y") }

        watcher().start()

        assertEquals("plain.bin", 1, looked.count { it == plain })
        assertEquals("sub/inner.bin", 1, looked.count { it == inner })
    }

    @Test
    fun a_move_in_or_a_close_onto_an_unwritten_name_lets_it_be_looked_up() {
        val held = File(download, "held.bin").apply { createNewFile() }
        val closed = File(download, "closed.bin").apply { createNewFile() }
        val w = watcher()
        w.start()
        checkNotNull(observers[download])(FileObserver.CREATE, held.name)
        checkNotNull(observers[download])(FileObserver.CREATE, closed.name)
        assertFalse("created: unwritten", quiet.mayLookAgain(held.path, periodic = false))

        checkNotNull(observers[download])(FileObserver.MOVED_TO, held.name)
        checkNotNull(observers[download])(FileObserver.CLOSE_WRITE, closed.name)

        assertTrue("MOVED_TO: another file at the name", quiet.mayLookAgain(held.path, periodic = false))
        assertTrue("§35.1: closed, MODIFY heard or not", quiet.mayLookAgain(closed.path, periodic = false))
    }
}
