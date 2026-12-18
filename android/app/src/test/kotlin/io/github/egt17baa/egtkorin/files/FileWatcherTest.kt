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
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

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
    private val made = mutableListOf<File>()
    private val factory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
        observers[dir] = callback
        made += dir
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

    /**
     * Audit C-5: a flood of events overflows the system's event queue, and that overflow never reaches the watch. A
     * burst far above what a person makes asks for a recovery scan, once per burst; a few events do not.
     */
    @Test
    fun a_burst_of_events_asks_for_a_recovery_scan() {
        var overflows = 0
        var nowNs = 0L
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                onOverflow = { overflows++ },
                nanos = { nowNs },
            )
        w.start()

        repeat(100) { event(download, FileObserver.CLOSE_WRITE, "f$it.bin") }
        assertEquals(0, overflows)

        repeat(20_000) { event(download, FileObserver.CREATE, "f$it.bin") }
        assertEquals(1, overflows)

        // A second later the count starts again.
        nowNs += 2_000_000_000L
        repeat(100) { event(download, FileObserver.CLOSE_WRITE, "g$it.bin") }
        assertEquals(1, overflows)
    }

    /**
     * Review NR-2: a burst may mean the system's queue overflowed and dropped the events of new folders: the watch is
     * not complete until a full re-walk that drops nothing.
     */
    @Test
    fun a_burst_keeps_the_watch_incomplete_until_a_clean_re_walk() {
        val w = FileWatcher(listOf(WatchedRoot(download, 2)), factory, {}, StorageAccess { granted }, nanos = { 0L })
        w.start()
        assertTrue(w.live.value.complete)

        repeat(FileWatcher.BURST_EVENTS) { event(download, FileObserver.CLOSE_WRITE, "f$it.bin") }

        assertTrue("a burst must not read complete", !w.live.value.complete)
        w.refresh()
        assertTrue(w.live.value.complete)
    }

    /**
     * Director decisions-7 §11 (backstop): «complete» needs a clean full re-walk at most two periods old by the
     * monotonic clock; older ⇒ not complete, until a clean re-walk.
     */
    @Test
    fun no_clean_re_walk_for_two_periods_is_not_complete() {
        var now = 1_000L
        // Held: the publish past the bound asks for a re-walk (review NR3-4), run here by the last refresh.
        val later = ArrayDeque<() -> Unit>()
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                handOff = { later += it },
                elapsedMs = { now },
            )
        w.start()
        assertTrue(w.live.value.complete)

        now += 2 * FileWatcher.REWALK_PERIOD_MS
        w.republish()
        assertTrue("two periods old is still fresh", w.live.value.complete)

        now += 1
        w.republish()
        assertTrue("older than two periods must not be complete", !w.live.value.complete)
        assertTrue(!w.coverage().complete)

        w.refresh()
        assertTrue(w.live.value.complete)
    }

    /**
     * Director decisions-7 §11 (backstop): a folder that slipped in without an event is watched by the next refresh,
     * and a recovery scan is asked for, which hands on the files written into it before its watch.
     */
    @Test
    fun a_folder_that_slipped_in_is_watched_by_a_refresh_with_a_recovery() {
        var overflows = 0
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                onOverflow = { overflows++ },
            )
        w.start()
        assertEquals("the first walk asks for nothing (the host recovers at start)", 0, overflows)
        val slipped = File(download, "slipped").apply { mkdir() }

        w.refresh()

        assertTrue(slipped in w.live.value.watched)
        assertEquals(1, overflows)
        w.refresh()
        assertEquals("nothing new, nothing asked", 1, overflows)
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
            )
        w.start()
        moved.mkdir()
        val doc = File(moved, "doc.pdf").apply { writeText("pdf") }
        val ok = File(moved, "ok.pdf").apply { writeText("pdf") }

        event(download, FileObserver.MOVED_TO, "Telegram")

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
                listDir = { d -> d.listFiles()?.toList()?.plus(if (d == moved) listOf(File(d, ghost)) else emptyList()) },
            )
        w.start()
        moved.mkdir()
        val ok = File(moved, "ok.pdf").apply { writeText("pdf") }

        event(download, FileObserver.MOVED_TO, "Telegram")

        assertEquals(listOf(ok), offered)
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
            )
        w.start()
        moved.mkdir()
        File(moved, "sub").mkdir()
        File(moved, "sub/inside.pdf").writeText("pdf")

        event(download, FileObserver.MOVED_TO, "Telegram")

        assertTrue("$offered", offered.isEmpty())
        assertEquals("a loss is recorded", 1, overflows)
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

    private fun self(
        dir: File,
        mask: Int,
    ) = observers.getValue(dir).invoke(mask, null)

    /**
     * Audit C-1: a watched folder deleted, or renamed, ends its watch (`DELETE_SELF`, `MOVE_SELF`, with no name); the
     * same path created again is watched again, and the coverage drops the folder meanwhile.
     */
    @Test
    fun deleted_or_renamed_folder_is_watched_again_when_it_comes_back() {
        val w = watcher({})
        val a = File(download, "a").apply { mkdir() }
        w.start()
        assertEquals(listOf(download, a), w.live.value.watched)

        a.delete()
        self(a, FileObserver.DELETE_SELF)
        assertEquals(listOf(download), w.live.value.watched)
        assertTrue(a in stopped)

        a.mkdir()
        event(download, FileObserver.CREATE, "a")
        assertEquals(2, made.count { it == a })
        assertEquals(listOf(download, a), w.live.value.watched)

        // Renamed: the old path is no longer watched; the new name, moved in, is.
        val b = File(download, "b")
        a.renameTo(b)
        self(a, FileObserver.MOVE_SELF)
        event(download, FileObserver.MOVED_TO, "b")
        assertEquals(listOf(download, b), w.live.value.watched)
    }

    /** Audit C-1: a folder created again at a watched path (its delete not seen yet) replaces the old watch. */
    @Test
    fun folder_created_at_a_watched_path_replaces_the_old_watch() {
        val w = watcher({})
        val a = File(download, "a").apply { mkdir() }
        w.start()

        a.delete()
        a.mkdir()
        event(download, FileObserver.CREATE, "a")

        assertTrue(a in stopped)
        assertEquals(2, made.count { it == a })
        assertEquals(listOf(download, a), w.live.value.watched)
    }

    /** Audit C-1: a subfolder deleted (seen by its parent) leaves the coverage. */
    @Test
    fun subfolder_deleted_leaves_the_coverage() {
        val w = watcher({})
        val a = File(download, "a").apply { mkdir() }
        w.start()

        a.delete()
        event(download, FileObserver.DELETE, "a")

        assertEquals(listOf(download), w.live.value.watched)
    }

    /**
     * Audit C-1: `Download` itself deleted or moved is a missing root (never watched while it is gone); once it is
     * there again a refresh watches it again.
     */
    @Test
    fun lost_root_is_missing_until_a_refresh_finds_it_again() {
        var gaps = 0
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                onOverflow = { gaps++ },
            )
        w.start()

        download.deleteRecursively()
        self(download, FileObserver.DELETE_SELF)
        assertEquals(emptyList<File>(), w.live.value.watched)
        assertEquals(listOf(download), w.live.value.missing)
        assertTrue(gaps >= 1)
        w.refresh()
        assertEquals(listOf(download), w.live.value.missing)

        download.mkdirs()
        w.refresh()
        assertEquals(listOf(download), w.live.value.watched)
        assertEquals(emptyList<File>(), w.live.value.missing)
    }

    /** Audit C-2: a root that is not there at start is missing, not watched. */
    @Test
    fun root_absent_at_start_is_missing() {
        download.delete()

        val coverage = watcher({}).start()

        assertTrue(coverage.watched.isEmpty())
        assertEquals(listOf(download), coverage.missing)
        assertTrue(observers.isEmpty())
    }

    /**
     * Audit C-3: an app that fills the 64 slots with empty folders cannot blind the real ones. `Download` and the
     * messaging folders that save into it (Telegram, Signal) come first, then folders with something in them; empty
     * ones last.
     */
    @Test
    fun known_and_used_folders_come_before_empty_ones() {
        val junk = (1..70).map { File(download, "A%02d".format(it)).apply { mkdir() } }
        val telegram = File(download, "Telegram").apply { mkdir() }
        val used = File(download, "Z").apply { mkdir() }
        File(used, "doc.pdf").writeText("pdf")
        val w = watcher({})

        val coverage = w.start()

        assertEquals(download, coverage.watched.first())
        assertTrue(telegram in coverage.watched)
        assertTrue(used in coverage.watched)
        assertEquals(WatchedFolders.MAX_DIRS, coverage.watched.size)
        assertTrue(coverage.overflow.all { it in junk })
    }

    /** Audit C-3: a messaging folder created once the slots are full takes the slot of an empty folder. */
    @Test
    fun known_folder_created_when_full_evicts_an_empty_one() {
        (1..70).forEach { File(download, "A%02d".format(it)).mkdir() }
        val w = watcher({})
        w.start()

        val signal = File(download, "Signal").apply { mkdir() }
        event(download, FileObserver.CREATE, "Signal")

        assertTrue(signal in w.live.value.watched)
        assertEquals(WatchedFolders.MAX_DIRS, w.live.value.watched.size)
        assertEquals(70 - (WatchedFolders.MAX_DIRS - 1) + 1, w.live.value.overflow.size)
    }

    /** Audit C-3: a folder in the overflow that gets a file is watched at the next refresh, before an empty one. */
    @Test
    fun overflow_folder_in_use_is_watched_at_the_next_refresh() {
        val junk = (1..70).map { File(download, "A%02d".format(it)).apply { mkdir() } }
        val w = watcher({})
        w.start()
        val late = junk.last()
        assertTrue(late in w.live.value.overflow)

        File(late, "payload.apk").writeText("apk")
        w.refresh()

        assertTrue(late in w.live.value.watched)
        assertEquals(WatchedFolders.MAX_DIRS, w.live.value.watched.size)
    }

    /** Audit C-3: a folder whose watch did not start (the factory says so) is in the overflow, never listed watched. */
    @Test
    fun watch_that_did_not_start_is_overflow() {
        val a = File(download, "a").apply { mkdir() }
        val failing: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
            check(dir != a) { "not watching" }
            factory(dir, callback)
        }
        val w = FileWatcher(listOf(WatchedRoot(download, 2)), failing, {}, StorageAccess { granted })

        val coverage = w.start()

        assertEquals(listOf(download), coverage.watched)
        assertEquals(listOf(a), coverage.overflow)
    }

    /**
     * Review m3: a folder created and deleted before its hand-off is not left in the overflow (which would keep the
     * watch partial for ever); one already there is dropped at the next refresh.
     */
    @Test
    fun a_folder_gone_before_its_hand_off_leaves_no_overflow() {
        val later = mutableListOf<() -> Unit>()
        val onlyExisting: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
            check(dir.isDirectory) { "not watching" }
            factory(dir, callback)
        }
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                onlyExisting,
                {},
                StorageAccess { granted },
                handOff = { later += it },
            )
        w.start()
        val a = File(download, "a").apply { mkdir() }
        event(download, FileObserver.CREATE, "a")
        a.delete()
        event(download, FileObserver.DELETE, "a")
        later.forEach { it() }

        assertEquals(emptyList<File>(), w.live.value.overflow)
        assertTrue(w.live.value.complete)
    }

    /** Review m3: an overflow folder that is gone is dropped at the next refresh. */
    @Test
    fun a_gone_overflow_folder_is_dropped_at_the_next_refresh() {
        val a = File(download, "a").apply { mkdir() }
        val failing: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
            check(dir != a) { "not watching" }
            factory(dir, callback)
        }
        val w = FileWatcher(listOf(WatchedRoot(download, 2)), failing, {}, StorageAccess { granted })
        assertEquals(listOf(a), w.start().overflow)

        a.delete()
        w.refresh()

        assertEquals(emptyList<File>(), w.live.value.overflow)
    }

    /** Review m3: the overflow list is bounded; past its bound the watch is still partial. */
    @Test
    fun the_overflow_is_bounded() {
        val many = WatchedFolders.MAX_DIRS + FileWatcher.MAX_OVERFLOW + 50
        (1..many).forEach { File(download, "A%05d".format(it)).mkdir() }
        val w = watcher({}, depth = 1)

        val coverage = w.start()

        assertEquals(FileWatcher.MAX_OVERFLOW, coverage.overflow.size)
        assertTrue(!coverage.complete)
    }

    /**
     * Review m4: starting a watch (the system call and its check) runs outside the watch's lock, so the events of the
     * folders already watched are not held while it is slow.
     */
    @Test
    fun a_slow_watch_start_does_not_hold_other_folders_events() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val slow = File(download, "slow")
        val slowFactory: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
            if (dir == slow) {
                entered.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
            factory(dir, callback)
        }
        val offered = Collections.synchronizedList(mutableListOf<File>())
        val w = FileWatcher(listOf(WatchedRoot(download, 2)), slowFactory, { offered += it }, StorageAccess { granted })
        w.start()
        slow.mkdir()
        val refresher = Thread { w.refresh() }.apply { start() }
        assertTrue(entered.await(10, TimeUnit.SECONDS))

        val f = File(download, "a.pdf").apply { writeText("pdf") }
        val eventThread = Thread { event(download, FileObserver.CLOSE_WRITE, f.name) }.apply { start() }
        eventThread.join(2_000)
        val handled = !eventThread.isAlive
        release.countDown()
        refresher.join()
        eventThread.join()

        assertTrue("the event waited for the slow watch start", handled)
        assertEquals(listOf(f), offered.toList())
        assertTrue(slow in w.live.value.watched)
    }

    /**
     * Review N1: folders the overflow cap could not list keep the watch incomplete, also once the listed ones are
     * deleted, until a full re-walk ends with nothing dropped.
     */
    @Test
    fun folders_dropped_by_the_cap_keep_the_watch_incomplete() {
        val many = WatchedFolders.MAX_DIRS + FileWatcher.MAX_OVERFLOW + 50
        (1..many).forEach { File(download, "A%05d".format(it)).mkdir() }
        val w = watcher({}, depth = 1)
        val listed = w.start().overflow

        for (dir in listed) {
            dir.delete()
            event(download, FileObserver.DELETE, dir.name)
        }

        assertEquals(emptyList<File>(), w.live.value.overflow)
        assertTrue("coverage must not be complete", !w.live.value.complete)
        // A refresh lists the dropped ones: still not complete, but nothing is forgotten.
        w.refresh()
        assertEquals(many - (WatchedFolders.MAX_DIRS - 1) - listed.size, w.live.value.overflow.size)
        // Once they are gone too, a full re-walk that drops nothing makes it complete.
        w.live.value.overflow
            .forEach { it.delete() }
        w.refresh()
        assertTrue(w.live.value.complete)
    }

    /**
     * Review N2: a folder of the overflow stays listed there while its watch starts; it leaves the overflow only once
     * it is watched.
     */
    @Test
    fun an_overflow_folder_stays_listed_while_its_watch_starts() {
        val a = File(download, "a").apply { mkdir() }
        var fail = true
        var listedWhileStarting: Boolean? = null
        lateinit var w: FileWatcher
        val f: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
            if (dir == a) {
                if (fail) error("not watching")
                listedWhileStarting = a in w.coverage().overflow
            }
            factory(dir, callback)
        }
        w = FileWatcher(listOf(WatchedRoot(download, 2)), f, {}, StorageAccess { granted })
        assertEquals(listOf(a), w.start().overflow)

        fail = false
        w.refresh()

        assertEquals(true, listedWhileStarting)
        assertTrue(a in w.live.value.watched)
        assertEquals(emptyList<File>(), w.live.value.overflow)
    }

    /**
     * Review NR-1 (refresh): a folder made inside `a` after `a` was listed and before `a`'s watch started raises no
     * event. The watch lists `a` again once its watch is committed, so the new folder is watched (or the coverage is
     * not complete).
     */
    @Test
    fun a_folder_made_while_its_parent_watch_starts_is_watched_after_a_refresh() {
        val a = File(download, "a").apply { mkdir() }
        val b = File(a, "b")
        val f: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
            // The kernel's order: the folder appears before the watch exists, so no event is raised for it.
            if (dir == a) b.mkdir()
            factory(dir, callback)
        }
        val w = FileWatcher(listOf(WatchedRoot(download, 2)), f, {}, StorageAccess { granted })

        w.start()

        assertTrue("b must be watched once the watch reads complete", w.live.value.complete)
        assertTrue("b is watched: ${w.live.value.watched}", b in w.live.value.watched)
    }

    /** Review NR-1 (new folder): the same race for a folder created after the start (`mkdirs("a/b")`). */
    @Test
    fun a_folder_made_while_a_new_folder_watch_starts_is_watched() {
        val a = File(download, "a")
        val b = File(a, "b")
        val f: (File, (Int, String?) -> Unit) -> Stoppable = { dir, callback ->
            if (dir == a) b.mkdir()
            factory(dir, callback)
        }
        val w = FileWatcher(listOf(WatchedRoot(download, 2)), f, {}, StorageAccess { granted })
        w.start()

        a.mkdir()
        event(download, FileObserver.CREATE, "a")

        assertTrue(w.live.value.complete)
        assertTrue("b is watched: ${w.live.value.watched}", b in w.live.value.watched)
    }

    /**
     * Review NR-1 (director decisions-7 §11, files): a created folder that already holds a closed file (an archive
     * unpacked into `Download`) raises no `CLOSE_WRITE` for it once watched: its files are handed on after its watch
     * starts.
     */
    @Test
    fun a_created_folder_hands_on_the_files_already_in_it() {
        val offered = mutableListOf<File>()
        val w = watcher({ offered += it })
        w.start()
        val a = File(download, "unpacked").apply { mkdir() }
        val inside = File(a, "payload.apk").apply { writeText("written before the watch") }

        event(download, FileObserver.CREATE, "unpacked")

        assertTrue(a in w.live.value.watched)
        assertEquals(listOf(inside), offered)
    }

    /** Review NR-1: a folder that cannot be listed again after its watch starts keeps the watch incomplete. */
    @Test
    fun a_folder_not_listed_after_its_watch_starts_keeps_the_watch_incomplete() {
        val a = File(download, "a").apply { mkdir() }
        var listings = 0
        val w =
            FileWatcher(
                listOf(WatchedRoot(download, 2)),
                factory,
                {},
                StorageAccess { granted },
                listDir = { d -> if (d == a && ++listings > 1) null else d.listFiles()?.toList() },
            )

        w.start()

        assertTrue(a in w.live.value.watched)
        assertTrue("the second listing of a failed", !w.live.value.complete)
    }

    /** Audit C-3: the inotify watches of the process are read from `/proc/self/fdinfo` by inode. */
    @Test
    fun inotify_fdinfo_names_the_watched_inodes() {
        val info =
            """
            pos: 0
            flags: 02004000
            mnt_id: 15
            ino: 1057
            inotify wd:2 ino:1a2b sdev:fd00011 mask:fce ignored_mask:0 fhandle-bytes:8 fhandle-type:1 f_handle:2b1a
            inotify wd:1 ino:ff sdev:fd00011 mask:fce ignored_mask:0 fhandle-bytes:8 fhandle-type:1 f_handle:ff00
            """.trimIndent()

        assertEquals(setOf(0x1a2bL, 0xffL), InotifyProbe.watchedInodes(info))
        assertEquals(emptySet<Long>(), InotifyProbe.watchedInodes("pos:\t0\nflags:\t02\n"))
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

    /**
     * Director decisions-7 §12.3: the second trigger listens to the whole external Files collection, not only the
     * downloads: a change to any file (a document a messaging app saved, an image) asks for a recovery scan.
     */
    @Test
    fun a_change_anywhere_in_the_files_collection_asks_for_a_recovery() {
        val resolver = RuntimeEnvironment.getApplication().contentResolver
        var recoveries = 0
        val observer = DownloadsObserver(resolver, Handler(Looper.getMainLooper())) { recoveries++ }
        observer.register()

        resolver.notifyChange(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL, 42), null)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(1, recoveries)

        observer.unregister()
        resolver.notifyChange(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL, 43), null)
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
