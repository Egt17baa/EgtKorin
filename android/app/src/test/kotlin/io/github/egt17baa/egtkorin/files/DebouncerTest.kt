// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Task 18: a file is handed on once it has had no event for 3 s and two reads 3 s apart agree (spec §5.4). */
@OptIn(ExperimentalCoroutinesApi::class)
class DebouncerTest {
    private val download = File("/storage/emulated/0/Download")

    @Test
    fun in_place_writer_with_pauses_analyzed_once_after_stable() {
        // Review point 1: a writer that writes in place, with pauses, is analysed once, when it is stable.
        val scope = TestScope()
        val offered = mutableListOf<Pair<Long, File>>()
        val f = File(download, "big.zip")
        var size = 0L
        var mtime = 1L
        val debouncer =
            Debouncer(
                scope,
                stamp = { FileIdentity(dev = 1, ino = 1, size = size, mtimeMs = mtime) },
                emit = { offered += scope.testScheduler.currentTime to it },
            )

        // t = 0: a first close; t = 2 s: another one (the wait starts again).
        debouncer.touch(f)
        scope.advanceTimeBy(2_000)
        size = 10
        debouncer.touch(f)
        // First read at t = 5 s. At t = 6.5 s, with no event (FUSE may not report another app's writes), the file grows
        // between the two reads (the second at t = 8 s): not stable yet.
        scope.advanceTimeBy(4_500)
        size = 20
        mtime = 2
        scope.advanceTimeBy(4_000)
        assertTrue("emitted while it was still changing: $offered", offered.isEmpty())
        // Stable from here: two reads 3 s apart agree, and it is emitted once.
        scope.advanceUntilIdle()

        assertEquals(1, offered.size)
        assertEquals(f, offered.single().second)
        assertTrue(offered.single().first >= 11_000)
    }

    /**
     * Re-triage AND-P (Debouncer): two reads agree only with the same identity ([FileIdentity]: device, inode, size,
     * mtime and ctime). A file written again at the same size with its date set back (only ctime moves), or replaced
     * by another file (another inode), between the two reads is not stable yet.
     */
    @Test
    fun a_new_ctime_or_inode_between_the_reads_is_not_stable() {
        val scope = TestScope()
        val offered = mutableListOf<Long>()
        var id = FileIdentity(dev = 1, ino = 1, size = 5, mtimeMs = 1, mtimeNs = 1_000_000, ctimeNs = 10)
        val debouncer =
            Debouncer(scope, stamp = { id }, emit = { offered += scope.testScheduler.currentTime })

        debouncer.touch(File(download, "same.apk"))
        // First read at t = 3 s; between it and the second (t = 6 s), only ctime changes.
        scope.advanceTimeBy(4_000)
        id = id.copy(ctimeNs = 20)
        // Between the second and the third (t = 9 s), the inode changes.
        scope.advanceTimeBy(3_000)
        id = id.copy(ino = 2)
        scope.advanceTimeBy(3_000)
        assertTrue("emitted while it was still changing: $offered", offered.isEmpty())
        scope.advanceUntilIdle()

        assertEquals(1, offered.size)
        assertTrue(offered.single() >= 12_000)
    }

    @Test
    fun debouncer_drops_a_file_that_went_away() {
        val scope = TestScope()
        val offered = mutableListOf<File>()
        val debouncer = Debouncer(scope, stamp = { null }, emit = { offered += it })

        debouncer.touch(File(download, "gone.part"))
        scope.advanceUntilIdle()

        assertTrue(offered.isEmpty())
    }

    /**
     * T-W2 (director decisions-7 §22.1, row8-report §5): a stamp that cannot be read once, for a file that is there, or
     * that cannot be told gone, is a loss: recorded once ([onLoss]), so a recovery finds the file. Never ignored.
     */
    @Test
    fun an_unreadable_stamp_of_a_file_that_is_there_is_a_loss() {
        for (there in listOf(true, null)) {
            val scope = TestScope()
            val offered = mutableListOf<File>()
            var losses = 0
            var reads = 0
            val debouncer =
                Debouncer(
                    scope,
                    stamp = { if (++reads == 2) null else FileIdentity(1, 1, 32, 1) },
                    emit = { offered += it },
                    onLoss = { losses++ },
                    exists = { there },
                )

            debouncer.touch(File(download, "payload.apk"))
            scope.advanceUntilIdle()

            assertEquals("exists=$there", 1, losses)
            assertTrue("exists=$there: $offered", offered.isEmpty())
        }
    }

    /** A path that is really gone (a temporary name renamed away: its new name raises its own event) stays silent. */
    @Test
    fun a_file_established_gone_is_no_loss() {
        val scope = TestScope()
        var losses = 0
        val debouncer =
            Debouncer(scope, stamp = { null }, emit = {}, onLoss = { losses++ }, exists = { false })

        debouncer.touch(File(download, "x.crdownload"))
        scope.advanceUntilIdle()

        assertEquals(0, losses)
    }

    /** The real presence check: a file there, a path never there, and a dangling link (there: not followed). */
    @Test
    fun presence_is_read_without_following_links() {
        val dir = kotlin.io.path.createTempDirectory("presence").toFile()
        try {
            val there = File(dir, "a.bin").apply { writeText("x") }
            assertEquals(true, FileStamps.exists(there))
            assertEquals(false, FileStamps.exists(File(dir, "never")))
            val link = File(dir, "dangling")
            java.nio.file.Files.createSymbolicLink(link.toPath(), File(dir, "missing").toPath())
            assertEquals("a dangling link is there", true, FileStamps.exists(link))
        } finally {
            dir.deleteRecursively()
        }
    }

    /** Review C-1: the kind of an entry, read without following a link. */
    @Test
    fun entry_type_is_read_without_following_links() {
        val dir = kotlin.io.path.createTempDirectory("entry").toFile()
        try {
            val f = File(dir, "a.bin").apply { writeText("x") }
            assertEquals(EntryType.REGULAR, FileStamps.entry(f))
            assertEquals(EntryType.FOLDER, FileStamps.entry(dir))
            assertEquals(EntryType.GONE, FileStamps.entry(File(dir, "never")))
            val link = File(dir, "link")
            java.nio.file.Files.createSymbolicLink(link.toPath(), f.toPath())
            assertEquals(EntryType.LINK, FileStamps.entry(link))
            // Rereview I-1 (N8): an `lstat` that fails with anything but «no such file» (here ENOTDIR, real I/O) is
            // unknown, never gone.
            assertEquals(EntryType.UNKNOWN, FileStamps.entry(File(f, "child")))
            val fifo = File(dir, "fifo")
            if (ProcessBuilder("mkfifo", fifo.path).start().waitFor() == 0) {
                assertEquals(EntryType.OTHER, FileStamps.entry(fifo))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun each_file_waits_on_its_own() {
        val scope = TestScope()
        val offered = mutableListOf<File>()
        val debouncer = Debouncer(scope, stamp = { FileIdentity(1, 1, 1, 1) }, emit = { offered += it })

        debouncer.touch(File(download, "a"))
        scope.advanceTimeBy(1_000)
        debouncer.touch(File(download, "b"))
        scope.advanceUntilIdle()

        assertEquals(listOf(File(download, "a"), File(download, "b")), offered)
    }

    /**
     * Re-triage T1718-m7: a wait that ends inside `launch` (an unconfined scope, no quiet time, a file already gone)
     * must not read its job before it is assigned, and must not leave its entry behind.
     */
    @Test
    fun a_wait_that_ends_at_once_leaves_nothing_behind() {
        val errors = mutableListOf<Throwable>()
        val scope = CoroutineScope(Dispatchers.Unconfined + CoroutineExceptionHandler { _, e -> errors += e })
        val debouncer = Debouncer(scope, quietMs = 0, stamp = { null }, emit = {})

        debouncer.touch(File(download, "gone.apk"))

        assertEquals(emptyList<Throwable>(), errors)
        assertEquals(0, debouncer.waitingCount())
    }

    /** Audit D-2 (b): a file written again forever, with an event each time, is handed on after a bounded wait. */
    @Test
    fun a_file_rewritten_forever_is_emitted_after_a_bounded_wait() {
        val scope = TestScope()
        val offered = mutableListOf<Long>()
        var size = 0L
        val debouncer =
            Debouncer(
                scope,
                stamp = { FileIdentity(1, 1, ++size, 1) },
                emit = { offered += scope.testScheduler.currentTime },
            )
        val f = File(download, "x.apk")

        repeat(300) {
            debouncer.touch(f)
            scope.advanceTimeBy(2_000)
        }

        assertTrue("never emitted while written every 2 s", offered.isNotEmpty())
        assertTrue("first emitted at ${offered.first()} ms", offered.first() <= Debouncer.MAX_WAIT_MS)
    }

    /**
     * Review m2: an event that arrives once a wait is capped is not lost: the file waits again after its hand-on, so
     * the content written last is handed on too.
     */
    @Test
    fun an_event_after_the_restart_cap_is_handed_on_again() {
        val scope = TestScope()
        var size = 1L
        val offered = mutableListOf<Long>()
        lateinit var debouncer: Debouncer
        val f = File(download, "x.apk")
        debouncer =
            Debouncer(
                scope,
                stamp = { FileIdentity(1, 1, size, 1) },
                emit = {
                    offered += size
                    if (offered.size == 1) {
                        // Written again while it is handed on: the event reaches a wait that no longer restarts.
                        size++
                        debouncer.touch(f)
                    }
                },
            )

        repeat(Debouncer.MAX_RESTARTS + 2) { debouncer.touch(f) }
        scope.advanceUntilIdle()

        assertEquals(listOf(1L, 2L), offered)
    }

    /** Audit D-2 (a) and C-5: past the cap a file is not kept waiting; a recovery scan is asked for instead. */
    @Test
    fun past_the_cap_files_are_left_to_a_recovery() {
        val scope = TestScope()
        var overflows = 0
        val debouncer =
            Debouncer(
                scope,
                stamp = { FileIdentity(1, 1, 1, 1) },
                emit = {},
                maxWaiting = 512,
                onOverflow = { overflows++ },
            )

        repeat(1_000) { debouncer.touch(File(download, "junk$it.txt")) }

        assertTrue(debouncer.waitingCount() <= 512)
        assertTrue("no recovery asked for", overflows >= 1)
        scope.advanceUntilIdle()
        assertEquals(0, debouncer.waitingCount())
    }
}
