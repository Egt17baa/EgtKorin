// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.ExperimentalCoroutinesApi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Re-review 2 of look, m-1, as director decisions-7 §33.1 now says: the set of names whose `CREATE` was heard and that
 * were never written is bounded ([LookGate.MAX_NAMES]); a name pushed out of it is counted, and is then any other name:
 * a walk looks it up, never silently kept back. Red with the bound removed (G7) or with the eviction not counted.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LookOpenedEvictedTest {
    @Test
    fun a_name_pushed_out_of_the_unwritten_names_is_counted_and_looked_up() {
        val looks = quietLooks()
        val first = "/storage/emulated/0/Download/first.bin"
        looks.event(first, LookGate.Seen.CREATED)
        assertFalse(looks.mayLookAgain(first, periodic = false))
        repeat(LookGate.MAX_NAMES) { i ->
            looks.event("/storage/emulated/0/Download/n$i.bin", LookGate.Seen.CREATED)
        }

        assertEquals("pushed out, counted", 1, looks.openedEvicted)
        assertTrue("any other name now: a walk looks it up", looks.mayLookAgain(first, periodic = false))
    }
}
