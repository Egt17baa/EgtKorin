// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** CRY-014: no two blocked domains share a notification id (and so a PendingIntent). */
class DangerIdsTest {
    @Test
    fun `domains whose hash codes collide still get different ids`() {
        val ids = DangerIds(maxDomains = 256, first = 0x1000)
        // "Aa" and "BB" have the same String.hashCode, so every combination below collides.
        val colliding = listOf("AaAa", "AaBB", "BBAa", "BBBB")
        assertEquals(1, colliding.map { it.hashCode() }.toSet().size)

        assertEquals(colliding.size, colliding.map(ids::idFor).toSet().size)
    }

    @Test
    fun `a domain keeps its id, so a repeated alert replaces the first one`() {
        val ids = DangerIds(maxDomains = 256, first = 0x1000)
        val first = ids.idFor("evil.example")
        ids.idFor("other.example")
        assertEquals(first, ids.idFor("evil.example"))
        assertNotEquals(first, ids.idFor("other.example"))
    }

    @Test
    fun `ids stay unique over a flood of distinct domains and the table stays bounded`() {
        val ids = DangerIds(maxDomains = 16, first = 0x1000)
        val seen = HashSet<Int>()
        repeat(10_000) { assertTrue("id reused", seen.add(ids.idFor("d$it.example"))) }
        assertTrue(ids.size <= 16)
    }

    @Test
    fun `ids never touch the fixed notification ids`() {
        val ids = DangerIds(maxDomains = 256, first = FilterNotifications.DANGER_ID_BASE)
        repeat(1_000) { assertTrue(ids.idFor("d$it.example") > FilterNotifications.ID_ERROR) }
    }

    @Test
    fun `the counter wraps without reusing an id that is still in the table`() {
        val ids = DangerIds(maxDomains = 4, first = 10, limit = 20) // a small space: wraps every 10 ids
        val window = ArrayDeque<Pair<String, Int>>()
        repeat(200) {
            val domain = "d$it"
            window.addLast(domain to ids.idFor(domain))
            if (window.size > 4) window.removeFirst()
            assertEquals("ids in use at step $it", window.size, window.map { p -> p.second }.toSet().size)
            assertTrue(window.all { (_, id) -> id in 10 until 20 })
        }
    }
}
