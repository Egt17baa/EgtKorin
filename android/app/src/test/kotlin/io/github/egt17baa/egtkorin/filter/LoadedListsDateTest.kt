// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.lists.ActiveLists
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/** The date of the lists the engine has loaded, as the filter's status gives it to the shield. */
class LoadedListsDateTest {
    private val clock = TestClock()
    private val native = FakeFilterNative()
    private val status = FilterStatus()
    private val runner = FilterRunner(native, FakeHost(), status, clock).also { it.claim() }

    @Test
    fun `the date of the loaded lists is published before the state - and stays after a reload that fails`() {
        val seen = mutableListOf<Pair<Long?, FilterState>>()
        val scope = CoroutineScope(Dispatchers.Unconfined)
        scope.launch { status.state.collect { seen += status.listsLoadedAtUnix.value to it } }
        val file = File("/data/lists/gen-1/phishing-0123456789abcdef.kfl")
        val newer = ActiveLists(1_796_100_000L, mapOf("phishing" to file))
        val first = testLists("phishing", "malware")

        runner.apply(inputs(lists = first))
        native.failUpdate = true
        runner.apply(inputs(lists = newer))
        assertEquals("the engine kept these", first.generatedAtUnix, status.listsLoadedAtUnix.value)
        native.failUpdate = false
        runner.apply(inputs(lists = newer))
        assertEquals(newer.generatedAtUnix, status.listsLoadedAtUnix.value)

        // One of them may be of an earlier publication: the date is the oldest.
        val mixed = first.copy(carriedAt = mapOf("phishing" to first.generatedAtUnix - 60))
        runner.apply(inputs(lists = mixed))
        assertEquals(first.generatedAtUnix - 60, status.listsLoadedAtUnix.value)
        runner.apply(inputs(lists = newer))

        scope.cancel()
        val dates = seen.filter { it.second is FilterState.Active }.map { it.first }
        assertEquals(listOf(first.generatedAtUnix, newer.generatedAtUnix), dates.take(2))

        // An instance that no longer owns the status writes nothing.
        FilterRunner(native, FakeHost(), status, clock).claim()
        runner.apply(inputs(lists = first))
        assertEquals(newer.generatedAtUnix, status.listsLoadedAtUnix.value)
    }
}
