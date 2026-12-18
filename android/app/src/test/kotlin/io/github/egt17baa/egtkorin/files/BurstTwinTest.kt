// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Director decisions-7 §33.1.2, reading (c) of §29: the kernel merges an event identical to the last unread one in
 * its queue, so two identical events delivered one after the other prove the queue was empty when the second was
 * queued, and a drained full queue never holds them. The burst rule counts such a twin once: one download (thousands
 * of `MODIFY` of one name) is not a burst; two files written in turn still count; one counter, fed by every observer.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BurstTwinTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private var losses = 0
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()
    private val offered = mutableListOf<File>()
    private val modified = mutableListOf<File>()

    private fun watcher(
        download: File,
        burst: BurstCounter = BurstCounter(),
    ) = FileWatcher(
        listOf(WatchedRoot(download, 2)),
        { dir, callback ->
            observers[dir] = callback
            Stoppable {}
        },
        { offered += it },
        StorageAccess { true },
        onOverflow = { losses++ },
        nanos = { 0L },
        looks = quietLooks(),
        onModified = { modified += it },
        burst = burst,
    ).also { it.start() }

    @Test
    fun one_download_is_not_a_burst() {
        val download = tmp.newFolder("Download")
        val w = watcher(download)
        val on = observers.getValue(download)

        on(FileObserver.CREATE, "big.zip")
        repeat(DOWNLOAD_WRITES) { on(FileObserver.MODIFY, "big.zip") }
        on(FileObserver.CLOSE_WRITE, "big.zip")

        assertEquals("losses", 0, losses)
        assertFalse("dropped: ${w.live.value}", w.live.value.unlisted)
        assertTrue(w.live.value.complete)
        assertEquals(listOf(File(download, "big.zip")), offered)
    }

    @Test
    fun two_files_written_in_turn_still_count() {
        val download = tmp.newFolder("Download")
        val w = watcher(download)
        val on = observers.getValue(download)

        repeat(FileWatcher.BURST_EVENTS / 2) {
            on(FileObserver.MODIFY, "a.zip")
            on(FileObserver.MODIFY, "b.zip")
        }

        assertEquals(1, losses)
        assertFalse(w.live.value.complete)
    }

    /** Twins in different folders are not twins: each folder is its own watch descriptor. */
    @Test
    fun the_same_name_in_two_folders_counts_twice() {
        val download = tmp.newFolder("Download")
        File(download, "sub").mkdirs()
        watcher(download)
        val top = observers.getValue(download)
        val sub = observers.getValue(File(download, "sub"))

        repeat(FileWatcher.BURST_EVENTS / 2) {
            top(FileObserver.MODIFY, "x.bin")
            sub(FileObserver.MODIFY, "x.bin")
        }

        assertEquals(1, losses)
    }

    /** §30.4: every observer feeds the one counter: an event of another watcher between two twins breaks the pair. */
    @Test
    fun an_event_of_another_watcher_between_twins_breaks_them() {
        val shared = BurstCounter()
        val one = tmp.newFolder("one")
        val two = tmp.newFolder("two")
        watcher(one, shared)
        val first = observers.getValue(one)
        watcher(two, shared)
        val second = observers.getValue(two)

        repeat(FileWatcher.BURST_EVENTS / 2) {
            first(FileObserver.MODIFY, "x.bin")
            second(FileObserver.MODIFY, "y.bin")
        }

        assertEquals(1, losses)
    }

    @Test
    fun the_process_has_one_counter() {
        assertTrue(BurstCounter.process === BurstCounter.process)
    }

    private companion object {
        /** One 64 MiB file in 8 KiB writes (facts run: one MODIFY per write, at most). */
        const val DOWNLOAD_WRITES = 8_192
    }
}
