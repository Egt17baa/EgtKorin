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
}
