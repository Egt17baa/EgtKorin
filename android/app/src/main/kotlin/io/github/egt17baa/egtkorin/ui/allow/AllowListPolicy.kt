// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.allow

import io.github.egt17baa.egtkorin.filter.EngineConfig

/**
 * How many exceptions the user may add. The filter sends never-block first and then the exceptions, capped at
 * [EngineConfig.MAX_ALLOW] entries and [EngineConfig.MAX_ALLOW_BYTES] of JSON; anything beyond is dropped there.
 * The user's share keeps room for never-block (tested against the repository file), so every exception the
 * screen accepts really reaches the engine.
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
    ): Boolean = domain in current || (current.size < MAX_ENTRIES && bytes(current) + cost(domain) <= MAX_BYTES)

    private fun cost(domain: String): Int = domain.length + JSON_OVERHEAD

    private const val JSON_OVERHEAD = 3
}

/** Outcome of an add or remove, shown once on the log and allow-list screens. */
sealed interface AllowMessage {
    data class Added(
        val domain: String,
    ) : AllowMessage

    data class Removed(
        val domain: String,
    ) : AllowMessage

    /** Not a valid domain name. */
    data object Invalid : AllowMessage

    /** The allow list is full ([AllowListPolicy]). */
    data object Full : AllowMessage

    /** The database failed (logged). */
    data object Failed : AllowMessage
}
