// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

/** §36.3: the by-name set of pushed-out names keeps the last [EvictedNames] capacity names, oldest out first. */
class EvictedNamesTest {
    @Test
    fun the_oldest_name_goes_out_past_the_bound() {
        val set = EvictedNames(capacity = 4)
        (1L..4L).forEach { assertFalse(set.add(it)) }
        assertTrue(set.add(5L))
        assertFalse(1L in set)
        (2L..5L).forEach { assertTrue(it in set) }
    }

    @Test
    fun a_name_kept_again_keeps_its_place() {
        val set = EvictedNames(capacity = 2)
        set.add(1L)
        assertFalse(set.add(1L))
        set.add(2L)
        assertTrue(set.add(3L))
        assertFalse(1L in set)
    }

    @Test
    fun a_removed_name_is_gone_and_never_pushes_another_out_early() {
        val set = EvictedNames(capacity = 2)
        set.add(1L)
        set.remove(1L)
        assertFalse(1L in set)
        assertFalse(set.add(2L))
        // Slot 0's entry is stale: nothing goes out for it.
        assertFalse(set.add(3L))
        assertTrue(2L in set && 3L in set)
    }

    @Test
    fun it_agrees_with_a_plain_model_over_random_adds_and_removes() {
        for (seed in 1..20) {
            val random = Random(seed)
            val capacity = 64
            val set = EvictedNames(capacity)
            // The model: each new name takes the next index; it goes out when the name `capacity` indexes later comes.
            val model = HashMap<Long, Int>()
            var next = 0
            repeat(5_000) {
                val h = random.nextLong(1, 300)
                if (random.nextInt(4) == 0) {
                    set.remove(h)
                    model.remove(h)
                } else {
                    set.add(h)
                    if (h !in model) {
                        model.entries.removeAll { it.value == next - capacity }
                        model[h] = next++
                    }
                }
                for (k in 1L until 300L) assertEquals("seed $seed key $k", k in model, k in set)
                assertEquals(model.size, set.size)
            }
        }
    }
}
