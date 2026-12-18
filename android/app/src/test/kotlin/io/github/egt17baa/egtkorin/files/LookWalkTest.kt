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
 * Director decisions-7 §25.3.4 for the watcher's own walks: a walk does not look up the names of a folder that changed
 * within X; they are typed X after the listing (a later step, counted as a walk, so the watch is not complete
 * meanwhile), and the files of a folder just created or moved in are handed on then.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LookWalkTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        Stoppable {}
    }
    private val looked = mutableListOf<File>()
    private val offered = mutableListOf<File>()
    private val later = mutableListOf<Pair<Long, () -> Unit>>()
    private var elapsed = 0L

    /** Every folder changed «now»: its names wait X after each listing. */
    private val busy =
        LookGate(xMs = 3_000, elapsedMs = { elapsed }, wallMs = { 1_000_000L }, folderMtimeMs = { 1_000_000L })

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private fun watcher() =
        FileWatcher(
            listOf(WatchedRoot(download, 2)),
            factory,
            onPath = { offered += it },
            access = StorageAccess { true },
            looks = busy,
            later = { ms, block -> later += ms to block },
            typeOf = { f ->
                looked += f
                FileStamps.entry(f)
            },
            isFolder = { f ->
                looked += f
                f.isDirectory
            },
        )

    private fun runLater() {
        while (later.isNotEmpty()) {
            val (ms, block) = later.removeAt(0)
            elapsed += ms
            block()
        }
    }

    @Test
    fun a_walk_types_no_name_of_a_folder_changed_within_x_until_x_after_its_listing() {
        val sub = File(download, "sub").apply { mkdir() }
        val file = File(download, "new.bin").apply { writeText("being written") }
        val w = watcher()

        w.start()

        assertFalse("looked up a new name: $looked", sub in looked || file in looked)
        assertFalse("complete before the names were typed", w.live.value.complete)
        assertEquals(listOf(3_000L), later.map { it.first })

        runLater()

        assertTrue(sub in w.live.value.watched)
        assertTrue(w.live.value.complete)
    }

    @Test
    fun a_created_folder_hands_its_files_on_x_after_its_listing() {
        val w = watcher()
        w.start()
        runLater()
        looked.clear()
        val unpacked = File(download, "unpacked").apply { mkdir() }
        val inside = File(unpacked, "payload.apk").apply { writeText("unpacked") }

        observers.getValue(download)(FileObserver.CREATE or FileWatcher.IN_ISDIR, unpacked.name)

        assertTrue(unpacked in w.live.value.watched)
        assertFalse("looked up a new file: $looked", inside in looked)
        assertTrue(offered.isEmpty())
        assertFalse(w.live.value.complete)

        runLater()

        assertEquals(listOf(inside), offered)
        assertTrue(w.live.value.complete)
    }
}
