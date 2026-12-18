// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import org.junit.Assert.assertEquals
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
 * Review I-1 and m-3 of the look round (the reviewer's probe, adopted): director decisions-7 §25.3.3 holds for the
 * watcher's walks too. A file whose first look read it empty, with no event since, is not looked up by the walk at a
 * start, at a refresh (the one before every recovery) or after; a start looks each other file up once; and an event on
 * the name lets it be looked up again (m-2: [LookGate.event] from the watcher).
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
    fun a_watcher_walk_does_not_look_up_an_empty_open_file() {
        val held = File(download, "held.bin").apply { createNewFile() }
        quiet.event(held.path, LookGate.Seen.CREATED)
        quiet.readEmptyOpen(held.path)
        val w = watcher()

        w.start()
        val atStart = looked.count { it == held }
        looked.clear()
        w.refresh()

        val atRefresh = looked.count { it == held }
        assertEquals("start=$atStart refresh=$atRefresh", listOf(0, 0), listOf(atStart, atRefresh))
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
    fun an_event_on_an_empty_open_name_lets_it_be_looked_up_again() {
        val held = File(download, "held.bin").apply { createNewFile() }
        val w = watcher()
        w.start()
        quiet.event(held.path, LookGate.Seen.CREATED)
        quiet.readEmptyOpen(held.path)

        checkNotNull(observers[download])(FileObserver.CLOSE_WRITE, held.name)

        assertTrue("CLOSE_WRITE ends the empty-open mark", quiet.mayLookAgain(held.path, periodic = false))
    }
}
