// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import kotlin.concurrent.thread

/**
 * What the watch could not know is never «Tiempo real»: a kernel table that cannot be read, and an exception while it
 * handled an event, a new folder, a step left for later or a file to hand over. The first is only not complete until
 * a pass reads the table; the others ask for a recovery too, at most one every 15 minutes.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WatchFailureTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val platform = PlatformObservers()
    private val root by lazy { tmp.newFolder("Download") }
    private var nowMs = 0L
    private var recoveries = 0

    /** Whether the coverage last published was complete when each recovery was asked for. */
    private val completeWhenAsked = mutableListOf<Boolean>()
    private var failing = false
    private var reads = 0
    private var table: () -> Set<Long>? = platform::kernelInodes
    private var handOff: (() -> Unit) -> Unit = { it() }
    private var later: (Long, () -> Unit) -> Unit = { _, step -> step() }
    private var looks = quietLooks()
    private var onPath: (File) -> Unit = { check(!failing) { "not handed over" } }
    private var isFolder: (File) -> Boolean = { it.isDirectory }
    private var folders: (File) -> List<File>? = { it.listFiles()?.toList() }
    private var nanos: () -> Long = System::nanoTime

    /** What happens while a recovery is being asked for. */
    private var whileAsking: () -> Unit = {}

    private fun started(): FileWatcher {
        val w = watcher()
        w.start()
        assertTrue("steady: ${w.live.value}", w.live.value.complete)
        assertEquals(0, recoveries)
        return w
    }

    private fun watcher(): FileWatcher {
        lateinit var w: FileWatcher
        w =
            FileWatcher(
                listOf(WatchedRoot(root, 2)),
                platform::factory,
                { onPath(it) },
                StorageAccess { true },
                handOff = { handOff(it) },
                onOverflow = {
                    recoveries++
                    completeWhenAsked += w.live.value.complete
                    whileAsking()
                },
                nanos = { nanos() },
                listDir = { folders(it) },
                elapsedMs = { nowMs },
                looks = looks,
                claims = WatchClaims(),
                later = { ms, step -> later(ms, step) },
                isFolder = { isFolder(it) },
                kernelWatches = {
                    reads++
                    table()
                },
            )
        return w
    }

    private fun fail(times: Int = 1) {
        failing = true
        repeat(times) { platform.fire(root, FileObserver.CLOSE_WRITE, "f$it.txt") }
        failing = false
    }

    // ---- the kernel's table ----

    @Test
    fun a_table_not_read_twice_is_not_complete_and_asks_for_no_recovery() {
        val w = started()
        table = { null }
        reads = 0
        w.refresh()
        assertEquals("read once more", 2, reads)
        assertFalse("${w.live.value}", w.live.value.complete)
        assertEquals("the folder is still watched", listOf(root), w.live.value.watched)

        // Tried again at the 15-minute pass: still unreadable, then read.
        nowMs += FileWatcher.REWALK_PERIOD_MS
        assertTrue(w.rewalkDue())
        table = { error("no table") }
        w.refresh()
        assertFalse("${w.live.value}", w.live.value.complete)
        nowMs += FileWatcher.REWALK_PERIOD_MS
        table = platform::kernelInodes
        w.refresh()
        assertTrue("${w.live.value}", w.live.value.complete)
        assertEquals("never a recovery", 0, recoveries)
    }

    @Test
    fun a_table_read_at_the_second_try_changes_nothing() {
        val w = started()
        var first = true
        table = { if (first) null.also { first = false } else platform.kernelInodes() }
        w.refresh()
        assertFalse("tried", first)
        assertTrue("${w.live.value}", w.live.value.complete)
        assertEquals(0, recoveries)
    }

    @Test
    fun an_unread_table_counts_only_with_a_folder_watched() {
        table = { null }
        started()
    }

    @Test
    fun a_descriptor_that_cannot_be_read_is_a_table_that_cannot_be_read() {
        assertEquals(setOf(1L, 2L, 3L), InotifyProbe.whole(listOf(setOf(1L, 2L), setOf(3L))))
        assertEquals("one that watches nothing was read", setOf(1L), InotifyProbe.whole(listOf(setOf(1L), emptySet())))
        assertNull(InotifyProbe.whole(listOf(setOf(1L, 2L), null)))
        assertNull(InotifyProbe.whole(listOf(null)))
        assertNull("no instance at all", InotifyProbe.whole(emptyList()))
    }

    @Test
    fun a_descriptor_whose_state_cannot_be_read_is_not_left_out() {
        val self = tmp.newFolder("self")
        val open = File(self, "fd").apply { mkdir() }
        val state = File(self, "fdinfo").apply { mkdir() }
        val inotify = Paths.get("anon_inode:inotify")
        Files.createSymbolicLink(File(open, "3").toPath(), inotify)
        File(state, "3").writeText("pos:\t0\ninotify wd:1 ino:1f sdev:3 mask:2 ignored_mask:0\n")
        Files.createSymbolicLink(File(open, "4").toPath(), Paths.get("/dev/null"))
        assertEquals(listOf(setOf(0x1fL)), InotifyProbe.descriptors(self))

        Files.createSymbolicLink(File(open, "5").toPath(), inotify)
        assertEquals(setOf(setOf(0x1fL), null), InotifyProbe.descriptors(self).toSet())
        assertNull(InotifyProbe.whole(InotifyProbe.descriptors(self)))
    }

    /** Set outside the lock, an older «complete» could take the place of a newer «not complete». */
    @Test
    fun the_coverage_is_published_in_the_order_it_was_read() {
        val w = started()
        val free = mutableListOf<Boolean>()
        val scope = CoroutineScope(Dispatchers.Unconfined)
        scope.launch {
            w.live.drop(1).collect {
                val other = thread { w.coverage() }
                other.join(200)
                free += !other.isAlive
            }
        }
        w.dropped()
        scope.cancel()
        assertEquals("another publish waits for this one", listOf(false), free)
    }

    // ---- an exception ----

    private fun assertCounted(
        what: String,
        w: FileWatcher,
    ) {
        assertFalse("$what: ${w.live.value}", w.live.value.complete)
        assertEquals(what, 1, recoveries)
        assertEquals("$what: published first", listOf(false), completeWhenAsked)
    }

    @Test
    fun an_event_that_failed_is_a_loss() {
        val w = started()
        fail()
        assertCounted("event", w)
    }

    @Test
    fun a_new_folder_that_failed_is_a_loss() {
        val w = started()
        val made = File(root, "new").apply { mkdir() }
        isFolder = { if (it == made) error("not looked up") else it.isDirectory }
        platform.fire(root, FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
        assertCounted("new folder", w)
    }

    @Test
    fun a_new_folder_that_could_not_be_handed_off_is_a_loss() {
        val w = started()
        val made = File(root, "new").apply { mkdir() }
        handOff = { error("no hand-off") }
        platform.fire(root, FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
        assertCounted("hand-off", w)
    }

    @Test
    fun a_file_of_a_new_folder_that_could_not_be_handed_over_is_a_loss() {
        val w = started()
        val made = File(root, "new").apply { mkdir() }
        File(made, "f.txt").writeText("x")
        onPath = { error("not handed over") }
        platform.fire(root, FileObserver.MOVED_TO or FileWatcher.IN_ISDIR, made.name)
        assertCounted("file", w)
    }

    /** A new folder changed just now: its names wait, and the step that reads them then fails, or never comes. */
    @Test
    fun a_step_left_for_later_that_failed_is_a_loss() {
        for (never in listOf(false, true)) {
            recoveries = 0
            completeWhenAsked.clear()
            var fresh = false
            looks =
                LookGate(
                    elapsedMs = { nowMs },
                    wallMs = { LookGate.X_MS * 1_000 },
                    folderMtimeMs = { if (fresh) LookGate.X_MS * 1_000 else 0L },
                    eventsWait = false,
                )
            isFolder = { it.isDirectory }
            var step: (() -> Unit)? = null
            later = { _, s -> if (never) error("no later") else step = s }
            val w = started()
            fresh = true
            val made = File(root, "new$never").apply { mkdir() }
            platform.fire(root, FileObserver.CREATE or FileWatcher.IN_ISDIR, made.name)
            if (!never) {
                assertEquals("waits", 0, recoveries)
                isFolder = { error("not looked up") }
                checkNotNull(step)()
            }
            assertCounted("later, never=$never", w)
            w.stop()
        }
    }

    // ---- a whole walk ----

    @Test
    fun a_walk_that_failed_is_a_loss_and_a_clean_one_ends_it() {
        val w = started()
        val listed = folders
        folders = { error("not listed") }
        w.refresh()
        assertCounted("walk", w)
        folders = listed
        w.refresh()
        assertTrue("${w.live.value}", w.live.value.complete)
        assertEquals(1, recoveries)
    }

    @Test
    fun a_first_walk_that_failed_does_not_stop_the_run() {
        val listed = folders
        folders = { error("not listed") }
        val w = watcher()
        assertFalse(w.start().complete)
        assertCounted("first walk", w)
        folders = listed
        w.refresh()
        assertEquals(listOf(root), w.live.value.watched)
        assertTrue("${w.live.value}", w.live.value.complete)
    }

    /** The folder left the watch before the walk failed, and a failure a moment ago keeps the walk from asking. */
    @Test
    fun a_deaf_folder_found_by_a_walk_that_failed_is_not_lost() {
        val w = started()
        fail()
        w.refresh()
        assertTrue("${w.live.value}", w.live.value.complete)
        assertEquals(1, recoveries)

        checkNotNull(platform.owner(root)).stop()
        val listed = folders
        folders = { error("not listed") }
        w.refresh()
        assertFalse("${w.live.value}", w.live.value.complete)
        assertEquals("its own recovery", 2, recoveries)

        folders = listed
        w.refresh()
        assertEquals("watched again", listOf(root), w.live.value.watched)
    }

    // ---- an event that failed before the gate heard it ----

    /** The gate still holds the name as empty: nobody would look it up until the weekly pass. */
    @Test
    fun a_file_whose_later_events_failed_is_read_by_the_15_minute_check() =
        runTest {
            val gate = quietLooks { nowMs }
            looks = gate
            val w = started()
            val file = File(root, "late.txt")
            platform.fire(root, FileObserver.CREATE, file.name)
            file.writeText("written")
            assertTrue("empty by the kernel's word", gate.unwritten(file.path))
            nanos = { error("no clock") }
            platform.fire(root, FileObserver.MODIFY, file.name)
            platform.fire(root, FileObserver.CLOSE_WRITE, file.name)
            nanos = System::nanoTime

            val offered = mutableListOf<String>()
            nowMs += FileWatcher.REWALK_PERIOD_MS
            w.refresh()
            scan(gate, periodic = false, queue = { offered.add(it) }).run()
            w.republish()
            assertTrue("read, or not complete", file.path in offered || !w.live.value.complete)

            scan(gate, periodic = true, queue = { offered.add(it) }).run()
            assertEquals(listOf(file.path), offered)
            w.refresh()
            assertTrue("${w.live.value}", w.live.value.complete)
        }

    // ---- how many recoveries ----

    @Test
    fun a_thousand_failures_ask_for_one_recovery_and_owe_one() {
        val w = started()
        fail(times = 1_000)
        assertEquals(1, recoveries)

        // A walk that ends clean does not pay what is owed.
        nowMs += FileWatcher.REWALK_PERIOD_MS - 1
        w.refresh()
        assertFalse("owed: ${w.live.value}", w.live.value.complete)
        assertEquals("within the 15 minutes", 1, recoveries)

        nowMs += 1
        w.refresh()
        assertEquals("the first pass after them", 2, recoveries)
        assertEquals("asked before anything complete is published", listOf(false, false), completeWhenAsked)
        assertTrue("paid: ${w.live.value}", w.live.value.complete)

        nowMs += FileWatcher.REWALK_PERIOD_MS
        w.refresh()
        assertEquals("nothing more is owed", 2, recoveries)
    }

    @Test
    fun one_failure_after_the_15_minutes_asks_at_once() {
        val w = started()
        fail()
        nowMs += FileWatcher.REWALK_PERIOD_MS
        w.refresh()
        assertTrue("one alone owes nothing: ${w.live.value}", w.live.value.complete)
        fail()
        assertEquals(2, recoveries)
    }

    @Test
    fun the_owed_recovery_counts_for_the_next_15_minutes() {
        val w = started()
        fail(times = 2)
        nowMs += FileWatcher.REWALK_PERIOD_MS
        w.refresh()
        assertEquals(2, recoveries)
        nowMs += 1
        fail()
        assertEquals("asked a moment ago", 2, recoveries)
        assertFalse(w.live.value.complete)
    }

    @Test
    fun a_failure_while_the_owed_recovery_is_asked_for_is_still_owed() {
        val w = started()
        fail(times = 2)
        nowMs += FileWatcher.REWALK_PERIOD_MS
        whileAsking = {
            whileAsking = {}
            fail()
        }
        w.refresh()
        assertEquals("the owed one", 2, recoveries)
        assertFalse("${w.live.value}", w.live.value.complete)

        w.refresh()
        assertFalse("a clean walk does not pay it: ${w.live.value}", w.live.value.complete)
        nowMs += FileWatcher.REWALK_PERIOD_MS
        w.refresh()
        assertEquals("asked for after the 15 minutes", 3, recoveries)
        assertTrue("${w.live.value}", w.live.value.complete)
    }

    // ---- the whole host ----

    private var atEachPass: () -> Unit = {}
    private var passes = 0
    private var failEvents = false
    private var failWalks = false

    private fun TestScope.host(): FileWatchHost {
        val background = backgroundScope.coroutineContext
        val access = StorageAccess { true }
        val gate = quietLooks { testScheduler.currentTime }
        return FileWatchHost.create(
            roots = listOf(WatchedRoot(root, 2)),
            access = access,
            queue = FileOffers { true },
            recovery = { offers ->
                scan(gate, periodic = false, queue = offers) {
                    passes++
                    atEachPass()
                }
            },
            resolver = RuntimeEnvironment.getApplication().contentResolver,
            handler = Handler(Looper.getMainLooper()),
            parent = CoroutineScope(background + SupervisorJob(background[Job])),
            observerFactory = platform::factory,
            quietMs = 1_000L,
            elapsedMs = { testScheduler.currentTime },
            looks = gate,
            isFolder = { f ->
                check(!(failEvents && f.name == "new") && !(failWalks && f == root)) { "not looked up" }
                f.isDirectory
            },
        )
    }

    private fun scan(
        gate: LookGate,
        periodic: Boolean,
        queue: FileOffers,
        atRoot: () -> Unit = {},
    ) = RecoveryScan(
        roots = { listOf(WatchedRoot(root, 2)) },
        results = FakeFileScanDao(Cutter()),
        restored = FakeRestoredFileDao(Cutter()),
        queue = queue,
        access = StorageAccess { true },
        stamp = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null },
        listDir = { d ->
            if (d == root) atRoot()
            d.list()?.toList()
        },
        looks = gate,
        periodic = periodic,
    )

    private fun failingEvent() {
        failEvents = true
        platform.fire(root, FileObserver.CREATE or FileWatcher.IN_ISDIR, "new")
    }

    @Test
    fun one_lone_failure_goes_back_to_real_time_after_its_recovery() =
        runTest {
            val host = host()
            host.start()
            advanceTimeBy(5_000)
            runCurrent()
            assertTrue("steady: ${host.changes.first()}", host.changes.first().complete)
            val before = passes

            failingEvent()
            runCurrent()
            failEvents = false
            assertFalse("${host.changes.first()}", host.changes.first().complete)
            advanceTimeBy(10_000)
            runCurrent()
            assertEquals("one recovery", before + 1, passes)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().complete)
            host.stop()
        }

    @Test
    fun one_walk_that_failed_goes_back_to_real_time_after_its_recovery() =
        runTest {
            val host = host()
            host.start()
            advanceTimeBy(5_000)
            runCurrent()
            val before = passes

            failWalks = true
            host.refresh()
            failWalks = false
            assertFalse("${host.changes.first()}", host.changes.first().complete)
            advanceTimeBy(10_000)
            runCurrent()
            assertEquals("one recovery", before + 1, passes)
            assertTrue("«Tiempo real» comes back: ${host.changes.first()}", host.changes.first().complete)
            host.stop()
        }

    @Test
    fun a_walk_that_fails_at_each_pass_is_no_loop_and_never_real_time() =
        runTest {
            val host = host()
            host.start()
            advanceTimeBy(5_000)
            runCurrent()
            val before = passes
            failWalks = true
            host.refresh()
            repeat(60) { minute ->
                advanceTimeBy(60_000)
                runCurrent()
                assertFalse("minute $minute: ${host.changes.first()}", host.changes.first().complete)
            }
            assertTrue("a pass at each 15 minutes, no more: ${passes - before}", passes - before in 4..5)
            host.stop()
        }

    @Test
    fun a_failure_at_each_pass_is_no_loop_and_never_real_time() =
        runTest {
            val host = host()
            host.start()
            advanceTimeBy(5_000)
            runCurrent()
            val before = passes
            atEachPass = ::failingEvent
            failingEvent()
            repeat(60) { minute ->
                advanceTimeBy(60_000)
                runCurrent()
                assertFalse("minute $minute: ${host.changes.first()}", host.changes.first().complete)
            }
            assertTrue("a pass at each 15 minutes, no more: ${passes - before}", passes - before in 4..5)
            host.stop()
        }
}
