// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

/**
 * How many exceptions the user may add. The filter sends never-block first and then the exceptions, capped at
 * [EngineConfig.MAX_ALLOW] entries and [EngineConfig.MAX_ALLOW_BYTES] of JSON; anything beyond is dropped there.
 * The user's share keeps room for never-block (tested against the repository file), so every exception that is
 * stored really reaches the engine. Enforced on the only write path, [FilterCommands.allow]; the screens check it
 * too, only to word their message.
 */
object AllowListPolicy {
    private const val NEVER_BLOCK_ENTRIES = 256
    private const val NEVER_BLOCK_BYTES = 96 * 1024 // 64 KiB file read limit, plus JSON quotes and commas

    const val MAX_ENTRIES = EngineConfig.MAX_ALLOW - NEVER_BLOCK_ENTRIES
    const val MAX_BYTES = EngineConfig.MAX_ALLOW_BYTES - NEVER_BLOCK_BYTES

    /** JSON bytes [domains] take in the `allow` array: the name, two quotes and a comma each (names are ASCII). */
    fun bytes(domains: Collection<String>): Int = domains.sumOf { cost(it) }

    /** [domain] (normalized) may join [current]: it is already there, or both caps still hold with it. */
    fun canAdd(
        current: Collection<String>,
        domain: String,
    ): Boolean = domain in current || fits(current.size, bytes(current).toLong(), domain)

    /** A new [domain] fits next to [entries] exceptions that take [bytes] (as [bytes] counts them). */
    fun fits(
        entries: Int,
        bytes: Long,
        domain: String,
    ): Boolean = entries < MAX_ENTRIES && bytes + cost(domain) <= MAX_BYTES

    /** What one name adds; `AllowedDomainDao.usage` computes the same sum in SQL. */
    fun cost(domain: String): Int = domain.length + JSON_OVERHEAD

    const val JSON_OVERHEAD = 3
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
