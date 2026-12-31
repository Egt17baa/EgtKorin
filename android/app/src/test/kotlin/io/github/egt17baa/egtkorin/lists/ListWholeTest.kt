// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import org.junit.Assert.assertEquals
import org.junit.Test

/** Only a manifest that names no such list as incomplete says that it came out whole. */
class ListWholeTest {
    private fun lists(incomplete: Set<String>?) = ActiveLists(1, emptyMap(), incomplete = incomplete)

    @Test
    fun each_list_has_its_own_mark() {
        val some = lists(setOf("hashes"))
        assertEquals(ListWhole.INCOMPLETE, some.wholeness("hashes"))
        assertEquals(ListWhole.WHOLE, some.wholeness("phishing"))
        assertEquals(ListWhole.WHOLE, lists(emptySet()).wholeness("hashes"))
    }

    @Test
    fun what_nobody_said_is_not_whole() {
        assertEquals(ListWhole.NOT_KNOWN, lists(null).wholeness("hashes"))
        assertEquals(ListWhole.NOT_KNOWN, null.wholeness("hashes"))
    }
}
