// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import io.github.egt17baa.egtkorin.TestHooks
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
     * Director decisions-7 §38.3 (a): one trace line per new folder, the ms from its folder's event to its observer
     * started (a hand-off that waits shows in it).
     */
    @Test
    fun a_new_folder_traces_the_ms_from_its_event_to_its_observer_started() {
        var now = 1_000L
        val later = ArrayDeque<() -> Unit>()
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                handOff = { later += it },
                elapsedMs = { now },
                looks = quietLooks(),
            )
        w.start()
        while (later.isNotEmpty()) later.removeFirst()()
        val made = File(download, "new").apply { mkdir() }

        event(download, FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
        now += 250
        while (later.isNotEmpty()) later.removeFirst()()

        assertTrue("watched", made in observers)
        assertTrue("traced", TestHooks.traced("rt8 watch observer_started ms=250 dir=${made.path}"))
    }

    /**
     * Review C-1: a file of a folder moved in whose type cannot be read at hand-on (its one `lstat` fails, §26.6) is
     * not handed on; that is a loss, so a recovery is asked for, never silence.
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
                // Its one lookup (§26.6) fails: its type is unknown to this process.
                typeOf = { f -> if (f.name == "doc.pdf") EntryType.UNKNOWN else FileStamps.entry(f) },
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
     * Director decisions-7 §38.2 (R-108): two entries with the same name in a moved-in folder's listing (one of them is
     * not the file it names) are a loss, never silence; the file the name opens is handed on once.
     */
    @Test
    fun a_moved_in_name_listed_twice_is_a_loss_and_its_file_handed_on_once() {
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
                    d.listFiles()?.toList()?.plus(if (d == moved) listOf(File(d, "ok.pdf")) else emptyList())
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
     * §38.2 at the walk's own listing: a name of a watched folder that does not open and is still listed when the
     * folder is listed once more (a name that is not UTF-8, or a folder this process cannot address), or a name listed
     * twice, leaves the watch not complete until a re-walk that finds none.
     */
    @Test
    fun a_walked_name_that_does_not_open_and_is_still_listed_leaves_the_watch_not_complete() {
        var extra = listOf("unaddressable")
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                listDir = { d ->
                    d.listFiles()?.toList()?.plus(if (d == download) extra.map { File(d, it) } else emptyList())
                },
                looks = quietLooks(),
            )
        w.start()
        assertTrue("a name still listed that does not open", !w.live.value.complete)

        File(download, "plain.txt").writeText("x")
        extra = listOf("plain.txt")
        w.refresh()
        assertTrue("a name listed twice", !w.live.value.complete)

        extra = emptyList()
        w.refresh()
        assertTrue("none left: complete again", w.live.value.complete)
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
     * Rereview I-1 (N10): a subfolder of a folder moved in whose type cannot be read at hand-on (its one `lstat` fails,
     * §26.6) is neither watched nor listed, and none of its files is handed on: a loss.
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
                // Its one lookup (§26.6) fails: its type is unknown to this process.
                typeOf = { f -> if (f.name == "sub") EntryType.UNKNOWN else FileStamps.entry(f) },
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
