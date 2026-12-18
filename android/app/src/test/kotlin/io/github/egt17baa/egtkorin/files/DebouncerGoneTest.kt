// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Director decisions-7 §26.2 (rereview I-2, mechanism A): a wait that ends with no stamp is «gone» only on the kernel's
 * own word, a DELETE or MOVED_FROM for that name after its last CREATE, CLOSE_WRITE or MOVED_TO; otherwise it is a loss
 * (a name EgtKorin cannot address is unknown, never gone). Nothing is looked up to tell.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DebouncerGoneTest {
    private val download = File("/storage/emulated/0/Download")
    private val scope = TestScope()
    private var losses = 0
    private val offered = mutableListOf<File>()
    private var stamps = 0

    private val debouncer =
        Debouncer(
            scope,
            stamp = {
                stamps++
                null
            },
            emit = { offered += it },
            onLoss = { losses++ },
            looks = quietLooks(),
        )

    @Test
    fun a_null_stamp_with_no_delete_event_is_a_loss() {
        // On Android a name that is not UTF-8 decodes to one that does not exist: `lstat` calls it gone (I-2).
        debouncer.touch(File(download, "payload.apk"))
        scope.advanceUntilIdle()

        assertEquals(1, losses)
        assertTrue(offered.isEmpty())
    }

    @Test
    fun a_delete_after_the_last_write_event_is_silent() {
        val f = File(download, "x.crdownload")
        debouncer.touch(f)
        scope.advanceTimeBy(1_000)
        debouncer.deleted(f)
        scope.advanceUntilIdle()

        assertEquals(0, losses)
        assertEquals("nothing is looked up but the stamp", 1, stamps)
    }

    @Test
    fun a_delete_then_a_later_write_event_of_the_same_name_is_a_loss() {
        val f = File(download, "again.apk")
        debouncer.touch(f)
        debouncer.deleted(f)
        debouncer.touch(f)
        scope.advanceUntilIdle()
        assertEquals("CLOSE_WRITE after the DELETE", 1, losses)

        // §33.1: a CREATE starts no wait (empty by the kernel's word); a MODIFY after the DELETE ends its word.
        val g = File(download, "created.apk")
        debouncer.modified(g)
        debouncer.deleted(g)
        debouncer.modified(g)
        scope.advanceUntilIdle()
        assertEquals("MODIFY after the DELETE", 2, losses)
    }

    /**
     * Review m-3 of the look round (§26.2e): an event past the restart bound (the dirty branch) ends a DELETE's word.
     */
    @Test
    fun a_write_event_past_the_restart_bound_after_a_delete_is_a_loss() {
        val f = File(download, "busy.apk")
        repeat(Debouncer.MAX_RESTARTS + 1) { debouncer.touch(f) }
        debouncer.deleted(f)
        debouncer.touch(f)
        scope.advanceUntilIdle()

        assertEquals("its wait, then the wait its last event asked for", 2, losses)
    }

    @Test
    fun a_delete_of_a_name_that_does_not_wait_is_nothing() {
        debouncer.deleted(File(download, "never.apk"))
        scope.advanceUntilIdle()

        assertEquals(0, losses)
        assertEquals(0, debouncer.waitingCount())
    }
}
