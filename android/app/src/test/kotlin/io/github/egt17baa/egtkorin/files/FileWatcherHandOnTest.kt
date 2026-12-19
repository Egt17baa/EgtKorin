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
     * Director decisions-7 §40.1 (R-108): a `CREATE` on a name that already has a file by what was heard, with no
     * `DELETE` or `MOVED_FROM` since, is an arrival one file cannot explain: a loss (a recovery is asked for), judged
     * at the event with no lookup. With an end heard between, it is a new file: no loss.
     */
    @Test
    fun a_create_twice_on_one_name_with_no_end_between_is_a_loss() {
        var overflows = 0
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                onOverflow = { overflows++ },
                looks = quietLooks(),
            )
        w.start()

        event(download, FileObserver.CREATE, "a.txt")
        event(download, FileObserver.DELETE, "a.txt")
        event(download, FileObserver.CREATE, "a.txt")
        assertEquals("an end between: a new file", 0, overflows)

        event(download, FileObserver.CREATE, "a.txt")
        assertEquals("no end between: one file cannot explain it", 1, overflows)
    }

    /** The watch of [download] whose listing adds [extra] names (one that does not open: a non-UTF-8 name, §38.2). */
    private class Listed(
        val watcher: FileWatcher,
        var extra: List<String>,
        var overflows: Int = 0,
    )

    /** The gate's and the watch's clock in the listed-watch cases. */
    private var clock = 1_000L

    private fun listedWatch(extra: List<String>): Listed {
        lateinit var l: Listed
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                onOverflow = { l.overflows++ },
                listDir = { d ->
                    d.listFiles()?.toList()?.plus(if (d == download) l.extra.map { File(d, it) } else emptyList())
                },
                elapsedMs = { clock },
                looks = quietLooks { clock },
            )
        l = Listed(w, extra)
        return l
    }

    /**
     * §40.1 rule 2: a name a listing counted unread is settled only by a listing. A twin that then opens under that
     * name (its `CREATE`, `MODIFY` and close heard) settles nothing: each event asks for a recovery, and the watch
     * stays not complete until a listing finds the name once and it opens.
     */
    @Test
    fun an_unread_name_then_a_twin_that_opens_is_not_complete_until_a_listing() {
        val l = listedWatch(listOf("x-mangled"))
        l.watcher.start()
        assertTrue("unread at the walk", !l.watcher.live.value.complete)
        l.overflows = 0

        File(download, "x-mangled").writeText("clean twin")
        event(download, FileObserver.CREATE, "x-mangled")
        event(download, FileObserver.MODIFY, "x-mangled")
        event(download, FileObserver.CLOSE_WRITE, "x-mangled")
        assertEquals("each event on a doubtful name asks for a recovery", 3, l.overflows)
        assertTrue("no event settles it", !l.watcher.live.value.complete)

        clock += 1
        l.watcher.refresh()
        assertTrue("listed twice: still not complete", !l.watcher.live.value.complete)

        l.extra = emptyList()
        clock += 1
        l.watcher.refresh()
        assertTrue(
            "listed once, but not looked at (its MODIFY is inside the quiet time): not settled, not complete",
            !l.watcher.live.value.complete,
        )

        clock += LookGate.X_MS
        l.watcher.refresh()
        assertTrue("a listing finds it once and it opens: complete", l.watcher.live.value.complete)
        l.overflows = 0
        event(download, FileObserver.MODIFY, "x-mangled")
        assertEquals("settled: an event is no loss", 0, l.overflows)
    }

    /**
     * §40.1 rule 2: a heard `DELETE` on a name a listing counted unread (it may be the twin that went) settles nothing:
     * it asks for a recovery, and the watch stays not complete until a listing without the unreadable entry.
     */
    @Test
    fun an_unread_name_with_a_twin_deleted_is_not_complete_until_a_listing() {
        val twin = File(download, "x-mangled").apply { writeText("clean twin") }
        val l = listedWatch(listOf("x-mangled"))
        l.watcher.start()
        assertTrue("listed twice at the walk", !l.watcher.live.value.complete)
        l.overflows = 0

        twin.delete()
        event(download, FileObserver.DELETE, "x-mangled")
        assertEquals("a DELETE on a doubtful name asks for a recovery", 1, l.overflows)
        assertTrue("no event settles it", !l.watcher.live.value.complete)

        clock += 1
        l.watcher.refresh()
        assertTrue("the unreadable entry still listed", !l.watcher.live.value.complete)

        l.extra = emptyList()
        clock += 1
        l.watcher.refresh()
        assertTrue("a listing without it: complete", l.watcher.live.value.complete)
        l.overflows = 0
        event(download, FileObserver.CREATE, "x-mangled")
        assertEquals("settled by that listing: an event is no loss", 0, l.overflows)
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
                looks = quietLooks { clock },
            )
        w.start()
        assertTrue("a name still listed that does not open", !w.live.value.complete)

        File(download, "plain.txt").writeText("x")
        extra = listOf("plain.txt")
        clock += 1
        w.refresh()
        assertTrue("a name listed twice", !w.live.value.complete)

        // §40.1 rule 2: only a listing that started after the doubt settles it.
        extra = emptyList()
        w.refresh()
        assertTrue("listed once in the instant of the doubt: not settled", !w.live.value.complete)

        clock += 1
        w.refresh()
        assertTrue("none left: complete again", w.live.value.complete)
    }

    /**
     * Director decisions-7 §40.3 m-1 (the review's mutant P4): the walk step deferred by X (§25.3.4: the folder changed
     * within X, so its names are typed later) drops the coverage too when one of those names does not open and is
     * still listed, or is listed twice. With neither, the watch is complete once the step has run.
     */
    @Test
    fun a_deferred_walk_step_with_a_name_that_does_not_open_leaves_the_watch_not_complete() {
        val cases = listOf("clean" to emptyList(), "unread" to listOf("unaddressable"), "twice" to listOf("plain.txt"))
        for ((case, extra) in cases) {
            val dir = tmp.newFolder("deferred-$case", "Download")
            File(dir, "plain.txt").writeText("x")
            val steps = ArrayDeque<() -> Unit>()
            // The folder changed just now by its own date: its names wait X.
            val gate =
                LookGate(elapsedMs = { 0L }, wallMs = { WALL_MS }, folderMtimeMs = { WALL_MS }, eventsWait = false)
            val w =
                FileWatcher(
                    listOf(WatchedRoot(dir, 2)),
                    factory,
                    {},
                    StorageAccess { granted },
                    listDir = { d -> d.listFiles()?.toList()?.plus(extra.map { File(d, it) }) },
                    elapsedMs = { 0L },
                    later = { _, step -> steps += step },
                    looks = gate,
                )
            w.start()
            assertEquals("$case: the names of a folder changed within X are typed later", 1, steps.size)
            assertTrue("$case: not complete while the step waits", !w.live.value.complete)

            steps.removeFirst()()
            assertEquals("$case: after the deferred step", case == "clean", w.live.value.complete)
        }
    }

    /**
     * Director decisions-7 §41.2 m-1 (the review's revert M11): a folder watched only now is listed again once its
     * watch is committed, and only the names the walk had not typed are typed then. Two equal names that came between
     * the two listings open as one file, so nothing but «listed twice» says one of them is unread: the watch is not
     * complete.
     */
    @Test
    fun two_equal_names_only_the_re_list_has_leave_the_watch_not_complete() {
        for ((case, times) in listOf("once" to 1, "twice" to 2)) {
            val dir = tmp.newFolder("relist-$case", "Download")
            File(dir, "plain.txt").writeText("x")
            val late = File(dir, "late.txt").apply { writeText("y") }
            var listings = 0
            val w =
                FileWatcher(
                    listOf(WatchedRoot(dir, 2)),
                    factory,
                    {},
                    StorageAccess { granted },
                    // The walk's listing has no `late.txt` yet; the re-list after the commit has it [times] times.
                    listDir = { d ->
                        val real = d.listFiles()!!.filter { it != late }
                        real + List(if (++listings > 1) times else 0) { late }
                    },
                    looks = quietLooks(),
                )
            w.start()
            assertEquals("$case: the walk's listing and the re-list", 2, listings)
            assertEquals("$case: complete only when no name is listed twice", case == "once", w.live.value.complete)
            // §41 minors m-A (2): the listing that saw the name twice says so in the debug trace, so the matrix reads
            // «a listing saw it» and not a later event on the doubted name as «a rule saw it».
            assertEquals("$case: traced", case == "twice", TestHooks.traced("rt8 watch unread dir=${dir.path}"))
        }
    }

    /** §41 minors m-A (2): the same for the walk's own listing of a folder (no lookup: the listing is in hand). */
    @Test
    fun a_name_the_walks_listing_has_twice_is_traced_as_unread() {
        val dir = tmp.newFolder("walk-twice", "Download")
        val f = File(dir, "a.txt").apply { writeText("x") }
        val w =
            FileWatcher(
                listOf(WatchedRoot(dir, 2)),
                factory,
                {},
                StorageAccess { granted },
                listDir = { d -> if (d == dir) listOf(f, f) else d.listFiles()!!.toList() },
                looks = quietLooks(),
            )
        w.start()
        assertEquals(false, w.live.value.complete)
        assertTrue(TestHooks.traced("rt8 watch unread dir=${dir.path}"))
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

    private companion object {
        /** A wall time far from 0: the gate's «now» in the deferred-step case. */
        const val WALL_MS = 1_800_000_000_000L
    }
}
