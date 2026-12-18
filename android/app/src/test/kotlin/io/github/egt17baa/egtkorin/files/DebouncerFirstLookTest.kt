// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Director decisions-7 §25.3.2 and .3: a file seen created is first looked up after its close (then the debounce) or X
 * after its `CREATE`, whichever comes first; a file its writer never closes is still offered; a first look that reads
 * it empty, with no close since, is not followed by another stamp before an event on it.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DebouncerFirstLookTest {
    private val f = File("/storage/emulated/0/Download/new.bin")
    private val scope = TestScope()
    private val looks = quietLooks()
    private val stamped = mutableListOf<Long>()
    private val offered = mutableListOf<Long>()
    private var losses = 0
    private var size = 32L

    private val debouncer =
        Debouncer(
            scope,
            quietMs = 3_000,
            stamp = {
                stamped += scope.testScheduler.currentTime
                FileIdentity(1, 1, size, 1)
            },
            emit = { offered += scope.testScheduler.currentTime },
            onLoss = { losses++ },
            looks = looks,
            firstLookMs = 3_000,
        )

    @Test
    fun a_created_file_is_first_looked_up_x_after_its_create() {
        debouncer.created(f)
        scope.advanceTimeBy(2_999)
        assertEquals("looked up before X", emptyList<Long>(), stamped)

        scope.advanceUntilIdle()

        assertEquals(3_000L, stamped.first())
    }

    @Test
    fun a_close_before_x_is_looked_up_after_the_close_and_the_debounce() {
        debouncer.created(f)
        scope.advanceTimeBy(1_000)
        debouncer.touch(f)
        scope.advanceUntilIdle()

        assertEquals(4_000L, stamped.first())
        assertEquals(1, offered.size)
    }

    @Test
    fun a_file_never_closed_is_still_offered() {
        debouncer.created(f)
        scope.advanceUntilIdle()

        assertEquals(1, offered.size)
        assertEquals(0, losses)
    }

    @Test
    fun an_empty_open_file_is_not_stamped_again_before_an_event() {
        size = 0
        // As the watcher does at a CREATE: the gate hears it first (§31.1), then the debouncer.
        looks.event(f.path, LookGate.Seen.CREATED)
        debouncer.created(f)
        scope.advanceUntilIdle()

        assertEquals("one look, then none", 1, stamped.size)
        assertTrue("nothing offered for an empty open file: $offered", offered.isEmpty())
        assertEquals("no loss either: the periodic check takes it", 0, losses)
        assertFalse(looks.mayLookAgain(f.path, periodic = false))

        // Its close (the watcher ends what the gate knew, then hands it on): stamped and offered as any closed file.
        looks.event(f.path)
        size = 32
        debouncer.touch(f)
        scope.advanceUntilIdle()

        assertEquals(1, offered.size)
    }

    @Test
    fun a_closed_empty_file_is_offered() {
        size = 0
        debouncer.touch(f)
        scope.advanceUntilIdle()

        assertEquals(1, offered.size)
    }
}
