// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/**
 * Re-review 2 of look, m-1: the set of names whose `CREATE` was heard is bounded ([LookGate.MAX_EMPTY_OPEN]); a name
 * pushed out of it is counted, and is then read as any other zero-byte file: offered, never silently kept back. Red
 * with the bound removed (G7), with the eviction not counted, or with the debouncer back to «record and return» on
 * any empty first look (G9).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LookOpenedEvictedTest {
    @Test
    fun a_name_pushed_out_of_the_open_names_is_counted_and_offered() {
        val scope = TestScope()
        val looks = quietLooks()
        val offered = mutableListOf<File>()
        val debouncer =
            Debouncer(
                scope,
                quietMs = 3_000,
                stamp = { FileIdentity(1, 1, 0, 1) },
                emit = { offered += it },
                looks = looks,
                firstLookMs = 3_000,
            )
        val first = File("/storage/emulated/0/Download/first.bin")
        // As the watcher does at a CREATE: the gate hears it, then the debouncer.
        looks.event(first.path, LookGate.Seen.CREATED)
        debouncer.created(first)
        repeat(LookGate.MAX_EMPTY_OPEN) { i ->
            looks.event("/storage/emulated/0/Download/n$i.bin", LookGate.Seen.CREATED)
        }

        scope.advanceUntilIdle()

        assertEquals("pushed out, counted", 1, looks.openedEvicted)
        assertEquals("read empty, not open by the kernel's word: offered", listOf(first), offered)
        assertEquals("not empty-open", 0, looks.emptyOpenNow.value)
    }
}
