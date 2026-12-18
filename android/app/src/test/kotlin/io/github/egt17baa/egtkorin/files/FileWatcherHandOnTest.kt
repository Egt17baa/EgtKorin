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
 * The files of a folder moved in, handed on by [FileWatcher] (director decisions-7 §22.1, §24; review C-1): an entry
 * that cannot be handed on and is not established gone is a loss, never silence.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileWatcherHandOnTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val granted = true
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        Stoppable {}
    }

    @Before
    fun setUp() {
        download = tmp.newFolder("storage", "Download")
    }

    private fun event(
        dir: File,
        mask: Int,
        name: String,
    ) = observers.getValue(dir).invoke(mask, name)

    /**
     * Review C-1: a file of a folder moved in whose type cannot be read at hand-on (its `stat` fails) is not handed on;
     * that is a loss, so a recovery is asked for, never silence.
     */
    @Test
    fun a_moved_in_file_that_does_not_stat_is_a_loss() {
        val offered = mutableListOf<File>()
        var overflows = 0
        val moved = File(download, "Telegram")
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                { offered += it },
                StorageAccess { granted },
                onOverflow = { overflows++ },
                listDir = { d ->
                    d.listFiles()?.map { f ->
                        if (f.name != "doc.pdf") {
                            f
                        } else {
                            // Its `stat` fails: neither a file nor a folder to this process.
                            object : File(f.path) {
                                override fun isFile() = false

                                override fun isDirectory() = false
                            }
                        }
                    }
                },
                looks = quietLooks(),
            )
        w.start()
        moved.mkdir()
        val doc = File(moved, "doc.pdf").apply { writeText("pdf") }
        val ok = File(moved, "ok.pdf").apply { writeText("pdf") }

        event(download, FileObserver.MOVED_TO or FileWatcher.IN_ISDIR, "Telegram")

        assertEquals(listOf(ok), offered.map { File(it.path) })
        assertTrue(doc.exists())
        assertEquals("a loss is recorded", 1, overflows)
    }

    /**
     * Decisions-7 §24.3: a name a moved-in folder's listing returns but `lstat` calls gone, and that a second listing
     * still returns, is not handed on and is a loss, never silence.
     */
    @Test
    fun a_moved_in_name_listed_but_gone_is_a_loss() {
        val offered = mutableListOf<File>()
        var overflows = 0
        val moved = File(download, "Telegram")
        val ghost = "unaddressable.pdf"
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                { offered += it },
                StorageAccess { granted },
                onOverflow = { overflows++ },
                listDir = { d ->
                    d.listFiles()?.toList()?.plus(if (d == moved) listOf(File(d, ghost)) else emptyList())
                },
                looks = quietLooks(),
            )
        w.start()
        moved.mkdir()
        val ok = File(moved, "ok.pdf").apply { writeText("pdf") }

        event(download, FileObserver.MOVED_TO or FileWatcher.IN_ISDIR, "Telegram")

        assertEquals(listOf(ok), offered)
        assertEquals("a loss is recorded", 1, overflows)
    }

    /**
     * Rereview I-1 (decisions-7 §26.1): a name a moved-in folder's listing returns but `lstat` calls gone, whose folder
     * then fails to list again, is not handed on and is a loss, never silence.
     */
    @Test
    fun a_moved_in_name_gone_whose_folder_fails_to_list_again_is_a_loss() {
        val offered = mutableListOf<File>()
        var overflows = 0
        val moved = File(download, "Telegram")
        var listings = 0
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                { offered += it },
                StorageAccess { granted },
                onOverflow = { overflows++ },
                listDir = { d ->
                    when {
                        d != moved -> d.listFiles()?.toList()
                        ++listings == 1 -> d.listFiles()?.toList()?.plus(File(d, "unaddressable.pdf"))
                        else -> null
                    }
                },
                looks = quietLooks(),
            )
        w.start()
        moved.mkdir()
        val ok = File(moved, "ok.pdf").apply { writeText("pdf") }

        event(download, FileObserver.MOVED_TO or FileWatcher.IN_ISDIR, "Telegram")

        assertEquals(listOf(ok), offered)
        assertEquals("listed twice", 2, listings)
        assertEquals("a loss is recorded", 1, overflows)
    }

    /**
     * Rereview I-1 (N10): a subfolder of a folder moved in whose `stat` fails at hand-on is neither watched nor listed,
     * and none of its files is handed on; read without following a link it is a folder, so that is a loss.
     */
    @Test
    fun a_moved_in_subfolder_that_does_not_stat_is_a_loss() {
        val offered = mutableListOf<File>()
        var overflows = 0
        val moved = File(download, "Telegram")
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                { offered += it },
                StorageAccess { granted },
                onOverflow = { overflows++ },
                listDir = { d ->
                    d.listFiles()?.map { f ->
                        if (f.name != "sub") {
                            f
                        } else {
                            // Its `stat` fails: neither a file nor a folder to this process.
                            object : File(f.path) {
                                override fun isFile() = false

                                override fun isDirectory() = false
                            }
                        }
                    }
                },
                looks = quietLooks(),
            )
        w.start()
        moved.mkdir()
        File(moved, "sub").mkdir()
        File(moved, "sub/inside.pdf").writeText("pdf")

        event(download, FileObserver.MOVED_TO or FileWatcher.IN_ISDIR, "Telegram")

        assertTrue("$offered", offered.isEmpty())
        assertEquals("a loss is recorded", 1, overflows)
    }
}
