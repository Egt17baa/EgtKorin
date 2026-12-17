// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.settings.FilterCategory

/**
 * How many exceptions the user may add. The filter sends never-block first and then the exceptions, capped at
 * [EngineConfig.MAX_ALLOW] entries and [EngineConfig.MAX_ALLOW_BYTES] of JSON; anything beyond is dropped there.
 * The user's share keeps room for never-block (tested against the repository file), so every exception that is
 * stored really reaches the engine. Enforced on the only write path, [FilterCommands.allow]; the screens check it
 * too, only to word their message.
 */
object AllowListPolicy {
    /**
     * The room kept for never-block: entries, and bytes of their object JSON. A hard cap, not an estimate: a file
     * of short names fits 64 KiB but takes far more JSON, so [EngineConfig.allow] sends never-block only within
     * this room and the service logs what it leaves out (the repository file fits; tested).
     */
    const val NEVER_BLOCK_ENTRIES = 256
    const val NEVER_BLOCK_BYTES = 96 * 1024

    const val MAX_ENTRIES = EngineConfig.MAX_ALLOW - NEVER_BLOCK_ENTRIES
    const val MAX_BYTES = EngineConfig.MAX_ALLOW_BYTES - NEVER_BLOCK_BYTES

    /**
     * JSON bytes [domains] take in the `allow` array as user exceptions of ads and trackers: each one's object
     * (`AllowEntry.user`) and a comma (names are ASCII). A screen's estimate only: the write path prices each row's
     * own categories ([cost]).
     */
    fun bytes(domains: Collection<String>): Int = domains.sumOf { cost(it) }

    /**
     * [domain] (normalized) may join [current] as an exception of ads and trackers: it is already there, or both caps
     * still hold with it. A screen's estimate only, to word its message: [FilterCommands.allow] decides.
     */
    fun canAdd(
        current: Collection<String>,
        domain: String,
    ): Boolean = domain in current || fits(current.size, bytes(current).toLong(), domain)

    /**
     * [domain] with [categories] fits next to [entries] other exceptions that take [bytes] (as [cost] counts them).
     */
    fun fits(
        entries: Int,
        bytes: Long,
        domain: String,
        categories: Set<FilterCategory> = UserException.DEFAULT,
    ): Boolean = entries < MAX_ENTRIES && bytes + cost(domain, categories) <= MAX_BYTES

    /**
     * What one exception adds: its object JSON (`AllowEntry.user`, its own [categories]) and a comma.
     * `AllowedDomainDao.usage` computes the same sum in SQL; a test pins both to the JSON for every set of categories.
     */
    fun cost(
        domain: String,
        categories: Set<FilterCategory> = UserException.DEFAULT,
    ): Int = domain.length + OBJECT_OVERHEAD + categoriesJsonBytes(categories)

    /** `["ads","trackers"]`: each kind quoted, commas between, the brackets. */
    private fun categoriesJsonBytes(categories: Set<FilterCategory>): Int {
        val kinds = FilterCategory.entries.filter { it in categories }.map { EngineConfig.kindOf(it) }
        return 2 + kinds.sumOf { it.length + 2 } + (kinds.size - 1).coerceAtLeast(0)
    }

    /**
     * The bytes of a user exception's JSON besides its name and its categories array: `{"domain":"","categories":}`
     * and a comma. The stored categories (`["ADS","TRACKERS"]`, [io.github.egt17baa.egtkorin.data.ScanConverters])
     * are exactly as long as the array sent, so `AllowedDomainDao.usage` adds their `LENGTH` to this.
     */
    const val OBJECT_OVERHEAD = 28
}

/** Outcome of adding an exception. */
enum class AllowResult {
    /** Stored (or already there). */
    ADDED,

    /** Not a valid domain name: nothing stored. */
    INVALID,

    /** The allow list is full ([AllowListPolicy]): nothing stored. */
    FULL,
}
