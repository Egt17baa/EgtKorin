// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.data.DomainNames
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.withKept
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import java.util.Locale

/** Everything the engine configuration is built from. */
data class FilterInputs(
    val settings: Settings,
    /** User exceptions (already normalized by the database layer), each with the categories it was granted. */
    val allowed: List<UserException>,
    /** Installed lists, or null before the first generation is installed. */
    val lists: ActiveLists?,
    val network: DefaultNetwork,
    /** `data/never-block.txt`, normalized. */
    val neverBlock: List<String>,
) {
    /** Paused at [nowMs]: a pause in the future (or until re-enabled). */
    fun isPaused(nowMs: Long): Boolean = settings.pausedUntilMs > nowMs

    /** «Operador» is chosen but the network has no usable DNS server: the filter forwards to Quad9 instead. */
    val usesOperatorStandIn: Boolean get() = settings.upstream == Upstream.OPERATOR && network.operatorDns.isEmpty()
}

/**
 * A user exception as the filter sends it: [domain] and its subdomains are let through for [categories] only, those
 * stored with it (`allowed_domains.categories`, version 6). [DEFAULT] is what every exception was before.
 */
data class UserException(
    val domain: String,
    val categories: Set<FilterCategory> = DEFAULT,
) {
    companion object {
        val DEFAULT: Set<FilterCategory> = setOf(FilterCategory.ADS, FilterCategory.TRACKERS)
    }
}

/**
 * One entry of the engine's `allow` array (docs/formats.md, "Filtro DNS"; engine stale-trust M5): [domain] and its
 * subdomains are let through only for [categories] (engine kinds). Sent as `{"domain":…,"categories":[…]}`.
 */
data class AllowEntry(
    val domain: String,
    val categories: List<String>,
) {
    /** This entry as JSON. */
    fun json(): String = "{\"domain\":${jsonString(domain)},\"categories\":${jsonArray(categories)}}"

    companion object {
        /**
         * A user exception: exactly the [categories] it was granted (engine stale-trust M5; allow-categories), in
         * declaration order; ads and trackers unless the user allowed more.
         */
        fun user(
            domain: String,
            categories: Set<FilterCategory> = UserException.DEFAULT,
        ) = AllowEntry(domain, FilterCategory.entries.filter { it in categories }.map(::kind))

        /** Never-block (connectivity checks, resolvers): every category. */
        fun neverBlock(domain: String) = AllowEntry(domain, FilterCategory.entries.map(::kind))

        private fun kind(c: FilterCategory): String = c.name.lowercase(Locale.ROOT)
    }
}

/** Builds the `configJson` of `nativeFilterStart`/`nativeFilterUpdate` (docs/formats.md, "Filtro DNS"). */
@Suppress("TooManyFunctions") // One function per part of the configuration and of what the shield says about it.
object EngineConfig {
    /** The engine's limit for `allow`. */
    const val MAX_ALLOW = 10_000

    /**
     * Bytes the `allow` array may take in the configuration. The engine refuses a `configJson` over
     * 1 MiB; the rest of it (resolvers, four list paths of at most 4096 bytes) stays far below the
     * remaining 256 KiB, so a long allowlist can never make every start fail.
     */
    const val MAX_ALLOW_BYTES = 768 * 1024

    /** The largest `never-block.txt` the service reads; the repository file is tested against it. */
    const val MAX_NEVER_BLOCK_BYTES = 64 * 1024
    private const val MAX_UPSTREAMS = 4

    // The fixed resolver lists (spec Plan 4 §6.3; docs/android.md, "Filtro DNS"): exactly these.
    private val QUAD9 = listOf("9.9.9.9:53", "149.112.112.112:53", "[2620:fe::fe]:53")
    private val CLOUDFLARE = listOf("1.1.1.1:53", "1.0.0.1:53", "[2606:4700:4700::1111]:53")

    /** The engine's name for [c]: `ads`, `trackers`, `phishing` or `malware`. */
    fun kindOf(c: FilterCategory): String = c.name.lowercase(Locale.ROOT)

    /**
     * 1 to 4 `ip:53` resolvers, IPv4 first (a send to IPv6 fails at once on IPv4-only networks and the
     * engine then tries the next one). «Operador»: the default network's DNS servers; while it has none
     * (no network, or only link-local servers) Quad9 is used so the filter keeps resolving.
     */
    fun upstreams(inputs: FilterInputs): List<String> =
        when (inputs.settings.upstream) {
            Upstream.QUAD9 -> QUAD9
            Upstream.CLOUDFLARE -> CLOUDFLARE
            Upstream.OPERATOR -> operator(inputs.network)
        }

    private fun operator(network: DefaultNetwork): List<String> {
        val servers = network.operatorDns.take(MAX_UPSTREAMS)
        return servers.ifEmpty { QUAD9 }
    }

    /**
     * Categories without effect, or whose effect is not backed by this publication: switched off, with no list
     * installed (or loaded: [FilterRunner] leaves a list the engine refused out of [ActiveLists.files]), or withheld by
     * the channel (FP-7: a fault, even while the copy the phone had goes on filtering). A category in [noList] is not
     * missing for lack of a list: the installed manifest does not name it, which is said on screen, never a fault.
     */
    fun missing(inputs: FilterInputs): Set<FilterCategory> {
        val lists = inputs.lists
        val files = lists?.files.orEmpty()
        val withheld = lists?.withheld.orEmpty()
        val scope = noList(inputs)
        return FilterCategory.entries
            .filter {
                val kind = kindOf(it)
                it !in inputs.settings.categories || kind in withheld || (files[kind] == null && it !in scope)
            }.toSet()
    }

    /**
     * FP-7 (amendment 66, decisions-7 §70.3, the owner's Q4 «Decirlo y seguir»): the categories outside what the
     * installed generation checks. Only [FilterCategory.MALWARE], and only when a generation is installed, its signed
     * manifest is known not to name `malware` ([ActiveLists.named], never [ActiveLists.files]: a named list the engine
     * refused must stay a fault) and the channel is known not to have withheld it. Anything not known is not scope. A
     * missing `phishing` is always a gap.
     */
    fun noList(inputs: FilterInputs): Set<FilterCategory> {
        val lists = inputs.lists
        val kind = kindOf(FilterCategory.MALWARE)
        val named = lists?.named
        val withheld = lists?.withheld
        val absent =
            named != null && withheld != null && kind !in named && kind !in withheld && lists.files[kind] == null
        return if (absent) setOf(FilterCategory.MALWARE) else emptySet()
    }

    /**
     * The `allow` array: never-block first ([AllowEntry.neverBlock]), then the user's exceptions ([AllowEntry.user],
     * each with its own categories; one with none lets nothing through and is not sent), one entry per domain (a
     * domain in both keeps never-block's), capped at [MAX_ALLOW] entries and [MAX_ALLOW_BYTES] bytes of the object
     * JSON, commas included.
     */
    fun allow(inputs: FilterInputs): List<AllowEntry> {
        var bytes = 0
        val users =
            inputs.allowed
                .filter { it.categories.isNotEmpty() }
                .map { AllowEntry.user(it.domain, it.categories) }
        val entries = reserved(inputs.neverBlock).map(AllowEntry::neverBlock) + users
        return entries
            .distinctBy { it.domain }
            .take(MAX_ALLOW)
            .takeWhile { entry ->
                bytes += size(entry)
                bytes <= MAX_ALLOW_BYTES
            }
    }

    /**
     * The never-block names that fit the room [AllowListPolicy] keeps for them ([AllowListPolicy.NEVER_BLOCK_ENTRIES]
     * entries, [AllowListPolicy.NEVER_BLOCK_BYTES] of JSON), in file order. Whatever does not fit is left out, so the
     * user's exceptions, which the policy caps to the rest, always reach the engine; the caller logs the difference.
     */
    fun reserved(neverBlock: List<String>): List<String> {
        var bytes = 0
        return neverBlock
            .distinct()
            .take(AllowListPolicy.NEVER_BLOCK_ENTRIES)
            .takeWhile { name ->
                bytes += size(AllowEntry.neverBlock(name))
                bytes <= AllowListPolicy.NEVER_BLOCK_BYTES
            }
    }

    private fun size(entry: AllowEntry): Int = entry.json().toByteArray().size + 1 // the comma

    /**
     * The `configJson`. Its `lists` are those of the filter categories only ([kindOf]): the `hashes` list and the
     * «Precaución» kinds ([io.github.egt17baa.egtkorin.lists.CAUTION_KINDS], Plan 5c Task 11), which block nothing,
     * never enter it, and never-block applies to the filter's lists alone.
     */
    fun json(
        inputs: FilterInputs,
        nowMs: Long,
    ): String =
        buildString {
            append("{\"upstream\":").append(jsonArray(upstreams(inputs)))
            append(",\"block_mode\":\"zero\",\"categories\":{")
            append(
                FilterCategory.entries.joinToString(",") {
                    "${jsonString(kindOf(it))}:${it in inputs.settings.categories}"
                },
            )
            append("},\"paused\":").append(inputs.isPaused(nowMs))
            append(",\"lists\":[")
            val files = inputs.lists?.withKept(nowMs).orEmpty() // FP-7: a kept copy filters too; its kind stays missing
            val lists =
                FilterCategory.entries.mapNotNull { c ->
                    val path = files[kindOf(c)]?.absolutePath
                    path?.let { "{\"kind\":${jsonString(kindOf(c))},\"path\":${jsonString(it)}}" }
                }
            append(lists.joinToString(","))
            val allow = allow(inputs).joinToString(",", "[", "]") { it.json() }
            append("],\"allow\":").append(allow).append('}')
        }

    /** The `upstreamJson` of `nativePassthroughStart`. */
    fun upstreamJson(inputs: FilterInputs): String = jsonArray(upstreams(inputs))

    /** `never-block.txt`: one domain per line, `#` starts a comment; invalid names are dropped. */
    fun parseNeverBlock(text: String): List<String> =
        text
            .lineSequence()
            .map { it.substringBefore('#').trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull(DomainNames::normalize)
            .distinct()
            .toList()
}

internal fun jsonArray(items: List<String>): String = items.joinToString(",", "[", "]") { jsonString(it) }

internal fun jsonString(s: String): String =
    buildString {
        append('"')
        s.forEach { c ->
            when {
                c == '"' -> append("\\\"")
                c == '\\' -> append("\\\\")
                c < ' ' -> append("\\u%04x".format(c.code))
                else -> append(c)
            }
        }
        append('"')
    }
