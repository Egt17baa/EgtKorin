// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * Director decisions-7 §36.3: the names pushed out of [LookGate]'s bounded `written` (and moved-in) marks, kept by name
 * as a 64-bit hash of the path (§37.2: keyed, [KeyedNameHash]; never 0), oldest first: a name is pushed out only after
 * [capacity] other names came in after it, so every name not ended by a [remove] among the last [capacity] stays.
 * With the hash keyed, two names share a value by chance only (§37.2: a [remove] then ends both, about 2^-48 per
 * removal).
 *
 * Memory, allocated at the first [add] (the first push-out) and held until the process ends: a linear-probing table of
 * `2 × capacity` slots (a `Long` key and an `Int` ring position each) and a ring of `capacity` hashes (`Long`): for
 * the default 65 536 names, 1 MiB + 512 KiB + 512 KiB = 2 MiB. Since §37.3 no span is kept per name (the gate keeps
 * one open span for every name past the bound). Not thread-safe: [LookGate] holds its lock around every call.
 */
internal class EvictedNames(
    private val capacity: Int = CAPACITY,
) {
    init {
        require(capacity > 0 && capacity and (capacity - 1) == 0) { "capacity must be a power of two" }
    }

    private val slots = capacity * 2
    private var keys: LongArray? = null
    private var positions: IntArray? = null
    private var ring: LongArray? = null
    private var head = 0

    /** How many names are kept now. */
    var size = 0
        private set

    /** Keeps [hash]. Returns whether a name kept before was pushed out past [capacity] by it. */
    fun add(hash: Long): Boolean {
        if (keys == null) allocate()
        val ring = ring!!
        // Kept already: its place in the order stays.
        if (positionOf(hash) >= 0) return false
        val old = ring[head]
        val out = old != 0L && positionOf(old) == head
        if (out) remove(old)
        ring[head] = hash
        put(hash, head)
        head = (head + 1) and (capacity - 1)
        return out
    }

    /** Whether [hash] is kept. */
    operator fun contains(hash: Long): Boolean = positionOf(hash) >= 0

    /** Forgets [hash] (a heard DELETE or MOVED_FROM of that name); its ring entry is then stale and skipped. */
    fun remove(hash: Long) {
        val keys = keys ?: return
        val positions = positions!!
        var i = slotOf(hash)
        while (keys[i] != 0L) {
            if (keys[i] == hash) {
                keys[i] = 0L
                size--
                shiftBack(i, keys, positions)
                return
            }
            i = (i + 1) and (slots - 1)
        }
    }

    private fun allocate() {
        keys = LongArray(slots)
        positions = IntArray(slots)
        ring = LongArray(capacity)
    }

    private fun positionOf(hash: Long): Int {
        val keys = keys ?: return -1
        var i = slotOf(hash)
        while (keys[i] != 0L && keys[i] != hash) i = (i + 1) and (slots - 1)
        return if (keys[i] == hash) positions!![i] else -1
    }

    private fun put(
        hash: Long,
        position: Int,
    ) {
        val keys = keys!!
        var i = slotOf(hash)
        while (keys[i] != 0L) i = (i + 1) and (slots - 1)
        keys[i] = hash
        positions!![i] = position
        size++
    }

    // Linear probing's deletion: every key after the hole that could sit in it moves back, so no search stops early.
    private fun shiftBack(
        start: Int,
        keys: LongArray,
        positions: IntArray,
    ) {
        var hole = start
        var i = (start + 1) and (slots - 1)
        while (keys[i] != 0L) {
            val home = slotOf(keys[i])
            val distanceHome = (i - home) and (slots - 1)
            val distanceHole = (i - hole) and (slots - 1)
            if (distanceHome >= distanceHole) {
                keys[hole] = keys[i]
                positions[hole] = positions[i]
                keys[i] = 0L
                hole = i
            }
            i = (i + 1) and (slots - 1)
        }
    }

    // The hash is keyed (§37.2), so its low bits are as good as any.
    private fun slotOf(hash: Long): Int = (hash and (slots - 1).toLong()).toInt()

    companion object {
        /** §36.3: at least 65 536 names. */
        const val CAPACITY = 65_536
    }
}
