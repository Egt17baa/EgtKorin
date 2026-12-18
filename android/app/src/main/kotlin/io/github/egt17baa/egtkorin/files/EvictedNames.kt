// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

/**
 * Director decisions-7 §36.3: the names pushed out of [LookGate]'s bounded `written` (and moved-in) marks, kept by name
 * as a 64-bit hash of the path ([hash]), oldest first: a name is pushed out only after [capacity] other names came in
 * after it, so every name not ended by a [remove] among the last [capacity] stays. A collision only gives a false
 * failure row (bad news), never «complete».
 *
 * Memory, allocated at the first [add] only: a linear-probing table of `2 × capacity` slots (a `Long` key and an `Int`
 * ring position each) and a ring of `capacity` entries (the hash and the span's two ends, `Long` each): for the default
 * 65 536 names, 1 MiB + 512 KiB + 1.5 MiB = 3 MiB. Not thread-safe: [LookGate] holds its lock around every call.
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
    private var ringFrom: LongArray? = null
    private var ringTo: LongArray? = null
    private var head = 0

    /** How many names are kept now. */
    var size = 0
        private set

    /** The wall-time span (from, to) of a name pushed out past [capacity] by an [add]. */
    data class PushedOut(
        val from: Long,
        val to: Long,
    )

    /**
     * Keeps [hash] (a name whose file last changed between [from] and [to], wall ms). Returns the span of the name it
     * pushed out past [capacity], or null.
     */
    fun add(
        hash: Long,
        from: Long,
        to: Long,
    ): PushedOut? {
        if (keys == null) allocate()
        val ring = ring!!
        val at = positionOf(hash)
        if (at >= 0) {
            // Kept already: its place in the order stays, its span widens.
            ringFrom!![at] = minOf(ringFrom!![at], from)
            ringTo!![at] = maxOf(ringTo!![at], to)
            return null
        }
        var out: PushedOut? = null
        val old = ring[head]
        if (old != 0L && positionOf(old) == head) {
            out = PushedOut(ringFrom!![head], ringTo!![head])
            remove(old)
        }
        ring[head] = hash
        ringFrom!![head] = from
        ringTo!![head] = to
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
        ringFrom = LongArray(capacity)
        ringTo = LongArray(capacity)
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

    private fun slotOf(hash: Long): Int = (mix(hash) and (slots - 1).toLong()).toInt()

    companion object {
        /** §36.3: at least 65 536 names. */
        const val CAPACITY = 65_536

        private const val FNV_OFFSET = -0x340d631b7bdddcdbL // 0xcbf29ce484222325
        private const val FNV_PRIME = 0x100000001b3L
        private const val MIX_1 = -0x40a7b892e31b1a47L // 0xbf58476d1ce4e5b9
        private const val MIX_2 = -0x6b2fb644ecceee15L // 0x94d049bb133111eb
        private const val SHIFT_1 = 30
        private const val SHIFT_2 = 27
        private const val SHIFT_3 = 31

        /** A path's 64-bit FNV-1a hash over its UTF-16 code units; never 0 (0 marks an empty slot). */
        fun hash(path: String): Long {
            var h = FNV_OFFSET
            for (c in path) {
                h = (h xor c.code.toLong()) * FNV_PRIME
            }
            return if (h == 0L) 1L else h
        }

        // A finaliser (splitmix64's), so the table's slots do not depend on the hash's low bits alone.
        private fun mix(x: Long): Long {
            var z = x
            z = (z xor (z ushr SHIFT_1)) * MIX_1
            z = (z xor (z ushr SHIFT_2)) * MIX_2
            return z xor (z ushr SHIFT_3)
        }
    }
}
