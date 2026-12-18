// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Director decisions-7 §37.2 (re-review fr36 I-1): the by-name set's hash is keyed (HMAC-SHA256, a key per gate from
 * `SecureRandom`, cut to 64 bits), so an app cannot choose two names that collide and end one name's mark by deleting
 * the other.
 */
class NameHashTest {
    private val a = "/s/Download/a.apk"
    private val b = "/s/Download/b.apk"

    /** A test seam that forces [a] and [b] to one value (an offline collision of a hash with no key). */
    private val forced: (String) -> Long = { p ->
        if (p == a || p == b) FORCED else (p.hashCode().toLong() shl 1) or 1L
    }

    private fun gate(nameHash: ((String) -> Long)? = null): LookGate =
        if (nameHash == null) {
            LookGate(elapsedMs = { 0L }, wallMs = { 0L }, folderMtimeMs = { 0L })
        } else {
            LookGate(elapsedMs = { 0L }, wallMs = { 0L }, folderMtimeMs = { 0L }, nameHash = nameHash)
        }

    /** [a] written, pushed out by [LookGate.MAX_NAMES] other written names, then [b] made and deleted. */
    private fun attack(g: LookGate) {
        g.event(a, LookGate.Seen.MODIFIED)
        repeat(LookGate.MAX_NAMES) { g.event("/s/Download/o/$it", LookGate.Seen.MODIFIED) }
        assertFalse(g.written(a))
        g.event(b, LookGate.Seen.CREATED)
        g.event(b, LookGate.Seen.ENDED)
    }

    /** §39 m-1: while nothing has been pushed out, no event computes a name's hash (no HMAC on the hot path). */
    @Test
    fun no_hash_is_computed_while_nothing_was_pushed_out() {
        var calls = 0
        val g = gate { p -> calls++.let { forced(p) } }
        for (seen in LookGate.Seen.entries) repeat(HASH_FREE_EVENTS) { g.event("/s/Download/n/$it", seen) }
        g.mayHaveBeenWritten("/s/Download/n/0", null)
        assertEquals(0, calls)
    }

    @Test
    fun two_names_forced_equal_through_the_seam_do_not_collide_in_a_production_gate() {
        // The seam reproduces the attack: with the two names equal, ending one ends the other's mark.
        val seamed = gate(forced)
        attack(seamed)
        assertFalse("the seam's collision ends a's mark", seamed.mayHaveBeenWritten(a, null))
        // The production gate: a is still «may have been written».
        val production = gate()
        assertNotEquals(production.nameHashOf(a), production.nameHashOf(b))
        attack(production)
        assertTrue(production.mayHaveBeenWritten(a, null))
    }

    @Test
    fun the_production_gates_are_keyed_each_with_its_own_key_and_not_by_the_seam() {
        val one = gate()
        val two = gate()
        assertTrue(one.keyedNameHash)
        assertTrue(LookGate.process.keyedNameHash)
        assertFalse(gate(forced).keyedNameHash)
        // Two gates (two processes) give one path different hashes; within a gate it is stable.
        assertNotEquals(one.nameHashOf(a), two.nameHashOf(a))
        assertEquals(one.nameHashOf(a), one.nameHashOf(a))
        assertNotEquals(LookGate.process.nameHashOf(a), one.nameHashOf(a))
        assertNotEquals(forced(a), one.nameHashOf(a))
        assertNotEquals(0L, one.nameHashOf(""))
    }

    /** §37.2: the cost of 5 000 hashes (a burst of deletes runs them under the gate's lock); printed, not asserted. */
    @Test
    fun five_thousand_hashes_are_measured() {
        val g = gate()
        val paths = (0 until CALLS).map { "/storage/emulated/0/Download/some-folder/file-$it.bin" }
        repeat(WARM) { paths.forEach { p -> g.nameHashOf(p) } }
        val start = System.nanoTime()
        var sink = 0L
        paths.forEach { p -> sink = sink xor g.nameHashOf(p) }
        val ns = System.nanoTime() - start
        println(
            "rt8 cost name_hash calls=$CALLS ms=${ns / NS_PER_MS} us_per_call=${ns / CALLS / NS_PER_US} " +
                "sink=${sink != 0L}",
        )
    }

    private companion object {
        const val FORCED = 0x5eedL
        const val HASH_FREE_EVENTS = 100
        const val CALLS = 5_000
        const val WARM = 3
        const val NS_PER_MS = 1_000_000L
        const val NS_PER_US = 1_000L
    }
}
