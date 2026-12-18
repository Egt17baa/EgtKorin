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
 * Director decisions-7 §33.1 (it replaces §25.3.2's look at X): a file seen created and never written is not looked up;
 * a `MODIFY` is first looked up a quiet time after the last one, with no close needed and no second read, and again
 * after a later one; a `MODIFY` is never a restart, so a long write is never a loss.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DebouncerModifyTest {
    private val f = File("/storage/emulated/0/Download/new.bin")
    private val scope = TestScope()
    private val looks = quietLooks { scope.testScheduler.currentTime }
    private val stamped = mutableListOf<Long>()
    private val offered = mutableListOf<Long>()
    private var losses = 0
    private var overflows = 0

    private val debouncer =
        Debouncer(
            scope,
            quietMs = Q,
            stamp = {
                stamped += scope.testScheduler.currentTime
                FileIdentity(1, 1, 32, stamped.size.toLong())
            },
            emit = { offered += scope.testScheduler.currentTime },
            onOverflow = { overflows++ },
            onLoss = { losses++ },
            looks = looks,
        )

    /** As the watcher does at a `MODIFY`: the gate hears it first, then the debouncer. */
    private fun modify() {
        looks.event(f.path, LookGate.Seen.MODIFIED)
        debouncer.modified(f)
    }

    @Test
    fun a_created_file_never_written_is_not_looked_up() {
        looks.event(f.path, LookGate.Seen.CREATED)
        debouncer.created(f)
        scope.advanceUntilIdle()

        assertEquals(emptyList<Long>(), stamped)
        assertEquals(emptyList<Long>(), offered)
        assertEquals(0, losses)
    }

    /** §35.3: a wait a `MODIFY` started whose `MODIFY` the gate no longer holds waits a full quiet time. */
    @Test
    fun a_modify_wait_with_no_last_modify_left_waits_a_full_quiet_time() {
        // As after the gate pushed the name out past its bound: the debouncer is told, the gate holds nothing.
        debouncer.modified(f)
        scope.advanceUntilIdle()

        assertEquals(listOf(Q), stamped)
        assertEquals(listOf(Q), offered)
    }

    @Test
    fun a_modify_is_looked_up_a_quiet_time_after_the_last_one_once() {
        modify()
        scope.advanceTimeBy(1_000)
        modify()
        scope.advanceTimeBy(1_000)
        modify()
        scope.advanceUntilIdle()

        assertEquals(listOf(2_000 + Q), stamped)
        assertEquals(listOf(2_000 + Q), offered)
    }

    @Test
    fun a_modify_after_its_read_is_read_again() {
        modify()
        scope.advanceTimeBy(Q + 500)
        modify()
        scope.advanceUntilIdle()

        assertEquals(listOf(Q, Q + 500 + Q), offered)
    }

    @Test
    fun a_modify_is_never_a_restart_and_a_long_write_is_no_loss() {
        repeat(Debouncer.MAX_RESTARTS * 5) {
            modify()
            scope.advanceTimeBy(100)
        }
        scope.advanceUntilIdle()

        assertEquals("one look, a quiet time after the last write: $stamped", 1, stamped.size)
        assertEquals(1, offered.size)
        assertEquals(0, losses + overflows)
    }

    @Test
    fun a_close_after_a_modify_is_looked_up_after_the_debounce() {
        modify()
        scope.advanceTimeBy(500)
        debouncer.touch(f)
        scope.advanceUntilIdle()

        assertTrue("$stamped", stamped.first() >= 500 + Q)
        assertEquals(1, offered.size)
    }

    @Test
    fun a_closed_file_the_gate_knows_nothing_of_is_offered() {
        debouncer.touch(f)
        scope.advanceUntilIdle()

        assertEquals(1, offered.size)
    }

    private companion object {
        const val Q = LookGate.X_MS
    }
}
