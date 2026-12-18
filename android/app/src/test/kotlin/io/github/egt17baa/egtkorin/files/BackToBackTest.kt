// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Director decisions-7 §26.4 (R-105): the system's queue overflowed when its reader drains a full queue, whatever the
 * reader's speed. The loss rule counts events delivered back to back, not events per second: a slow reader that
 * drains 16 384 queued events at 500 a second still records a loss.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BackToBackTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private var nowNs = 0L
    private var losses = 0
    private val observers = linkedMapOf<File, (Int, String?) -> Unit>()

    private fun watcher(download: File) =
        FileWatcher(
            listOf(WatchedRoot(download, 2)),
            { dir, callback ->
                observers[dir] = callback
                Stoppable {}
            },
            {},
            StorageAccess { true },
            onOverflow = { losses++ },
            nanos = { nowNs },
            looks = quietLooks(),
        ).also { it.start() }

    private fun deliver(
        download: File,
        count: Int,
        gapNs: Long,
    ) = repeat(count) {
        nowNs += gapNs
        observers.getValue(download)(FileObserver.CREATE, "f$it.bin")
    }

    @Test
    fun a_full_queue_drained_at_500_a_second_is_a_loss() {
        val download = tmp.newFolder("Download")
        watcher(download)

        deliver(download, 16_384, 2_000_000L)

        assertTrue("losses: $losses", losses >= 1)
    }

    @Test
    fun events_a_person_makes_are_no_loss() {
        val download = tmp.newFolder("Download")
        watcher(download)

        deliver(download, FileWatcher.BURST_EVENTS * 2, 200_000_000L)

        assertEquals(0, losses)
    }

    @Test
    fun a_run_that_goes_on_records_a_loss_per_threshold() {
        val download = tmp.newFolder("Download")
        watcher(download)

        deliver(download, FileWatcher.BURST_EVENTS * 3, 0L)

        assertEquals(3, losses)
    }
}
