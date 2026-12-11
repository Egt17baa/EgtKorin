// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.data.DomainNames
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.Upstream
import java.util.Locale

/** Everything the engine configuration is built from. */
data class FilterInputs(
    val settings: Settings,
    /** User exceptions (already normalized by the database layer). */
    val allowed: List<String>,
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

/** Builds the `configJson` of `nativeFilterStart`/`nativeFilterUpdate` (docs/formats.md, "Filtro DNS"). */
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

    /** Categories without effect: switched off, or with no list installed. */
    fun missing(inputs: FilterInputs): Set<FilterCategory> =
        inputs.lists?.files.orEmpty().let { files ->
            FilterCategory.entries.filter { it !in inputs.settings.categories || files[kindOf(it)] == null }.toSet()
        }

    /**
     * The `allow` array: never-block first, then the user's exceptions, without duplicates, capped at
     * [MAX_ALLOW] entries and [MAX_ALLOW_BYTES] bytes of JSON.
     */
    fun allow(inputs: FilterInputs): List<String> {
        var bytes = 0
        return (inputs.neverBlock + inputs.allowed)
            .distinct()
            .take(MAX_ALLOW)
            .takeWhile { name ->
                bytes += quote(name).toByteArray().size + 1 // the comma
                bytes <= MAX_ALLOW_BYTES
            }
    }

    fun json(
        inputs: FilterInputs,
        nowMs: Long,
    ): String =
        buildString {
            append("{\"upstream\":").append(array(upstreams(inputs)))
            append(",\"block_mode\":\"zero\",\"categories\":{")
            append(
                FilterCategory.entries.joinToString(",") {
                    "${quote(kindOf(it))}:${it in inputs.settings.categories}"
                },
            )
            append("},\"paused\":").append(inputs.isPaused(nowMs))
            append(",\"lists\":[")
            val files = inputs.lists?.files.orEmpty()
            val lists =
                FilterCategory.entries.mapNotNull { c ->
                    files[kindOf(c)]?.let { "{\"kind\":${quote(kindOf(c))},\"path\":${quote(it.absolutePath)}}" }
                }
            append(lists.joinToString(","))
            append("],\"allow\":").append(array(allow(inputs))).append('}')
        }

    /** The `upstreamJson` of `nativePassthroughStart`. */
    fun upstreamJson(inputs: FilterInputs): String = array(upstreams(inputs))

    /** `never-block.txt`: one domain per line, `#` starts a comment; invalid names are dropped. */
    fun parseNeverBlock(text: String): List<String> =
        text
            .lineSequence()
            .map { it.substringBefore('#').trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull(DomainNames::normalize)
            .distinct()
            .toList()

    private fun array(items: List<String>): String = items.joinToString(",", "[", "]") { quote(it) }

    private fun quote(s: String): String =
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
}
