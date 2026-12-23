// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import java.util.Random

/**
 * The links of `HostParityTest` (Plan 5c Task 24 Step 3, director §63.5.2): `core/crates/korin-core/tests/data/
 * host_corpus.tsv` read as the engine's own test reads it, and mutations of its links from a fixed seed. Pure, so that
 * `HostCorpusTest` proves it on the JVM.
 */
internal object HostCorpus {
    /** A row: the [link], unescaped, and the [host] a browser opens (no final dot), or null if it opens none. */
    data class Row(
        val link: String,
        val host: String?,
    )

    /** The rows of the TSV [text]; throws [IllegalArgumentException] for a line it does not know. */
    fun parse(text: String): List<Row> =
        text
            .lineSequence()
            .filter { it.isNotEmpty() && !it.startsWith("# ") }
            .map { line ->
                val columns = line.split('\t')
                require(columns.size == 2) { "a row has two columns" }
                Row(unescape(columns[0]), columns[1].takeIf { it != REJECTED })
            }.toList()

    /** Only `http` and `https` links are compared: other schemes have hosts of their own rules. */
    fun isWeb(link: String): Boolean = WEB.containsMatchIn(link)

    /** [count] links, each one of [bases] with one to three mutations; the same ones for the same [seed]. */
    fun mutations(
        bases: List<String>,
        count: Int,
        seed: Long,
    ): List<String> {
        val random = Random(seed)
        return List(count) {
            var link = bases[random.nextInt(bases.size)]
            repeat(1 + random.nextInt(MAX_STEPS)) { link = MUTATORS[random.nextInt(MUTATORS.size)](link, random) }
            link
        }
    }

    private val MUTATORS: List<(String, Random) -> String> =
        listOf(
            { link, random -> insert(link, "\\", random) },
            { link, random -> insert(link, "@", random) },
            { link, random -> insert(link, "%%%02x".format(random.nextInt(BYTES)), random) },
            { link, random -> insert(link, "\u3002", random) },
            { link, random -> insert(link, "\t", random) },
            { link, random -> insert(link, "\n", random) },
            { link, random -> upper(link, random) },
            { link, _ -> onHost(link) { "$it." } },
            { link, random -> onHost(link) { number(random) } },
        )

    /** [piece] somewhere after the scheme's colon, so the link stays `http` or `https`. */
    private fun insert(
        link: String,
        piece: String,
        random: Random,
    ): String {
        val from = link.indexOf(':') + 1
        val at = from + random.nextInt(link.length - from + 1)
        return link.substring(0, at) + piece + link.substring(at)
    }

    private fun upper(
        link: String,
        random: Random,
    ): String {
        val at = random.nextInt(link.length)
        return link.substring(0, at) + link[at].uppercaseChar() + link.substring(at + 1)
    }

    /** [change] applied to what is read at a glance as the host; the link unchanged if there is none. */
    private fun onHost(
        link: String,
        change: (String) -> String,
    ): String {
        val host = AUTHORITY.find(link)?.groups?.get(1) ?: return link
        return link.replaceRange(host.range, change(host.value))
    }

    /** One to four parts, each in decimal, octal (`0…`) or hexadecimal (`0x…`). */
    private fun number(random: Random): String =
        List(1 + random.nextInt(MAX_PARTS)) {
            val value = random.nextInt(BYTES + 1)
            when (random.nextInt(BASES)) {
                0 -> "0x" + value.toString(HEX)
                1 -> "0" + value.toString(OCTAL)
                else -> value.toString()
            }
        }.joinToString(".")

    private fun unescape(text: String): String =
        ESCAPE.replace(text) { match ->
            val code = match.groupValues[1]
            when (code) {
                "\\" -> "\\"
                "t" -> "\t"
                "n" -> "\n"
                "r" -> "\r"
                else -> String(Character.toChars(requireNotNull(HEX_ESCAPE.matchEntire(code)) { "an escape" }.hex()))
            }
        }

    private fun MatchResult.hex(): Int = groupValues[1].toInt(HEX)

    /** What `HostParityTest` compares besides the corpus. */
    const val SEED = 20_261_219L
    const val MUTATIONS = 2_000

    private const val REJECTED = "!"
    private const val MAX_STEPS = 3
    private const val MAX_PARTS = 4
    private const val BYTES = 256
    private const val BASES = 3
    private const val HEX = 16
    private const val OCTAL = 8
    private val WEB = Regex("^[\\u0000-\\u0020]*https?:", RegexOption.IGNORE_CASE)
    private val AUTHORITY = Regex("^[^:]*://([^/\\\\?#]+)")
    private val ESCAPE = Regex("\\\\(u\\{[0-9A-F]+\\}|.|$)")
    private val HEX_ESCAPE = Regex("u\\{([0-9A-F]+)\\}")
}

/**
 * What the engine's report and Chromium's `new URL(x).hostname` say of one link (Plan 5c Task 24 Step 3). A class
 * where the browser opens a host that no card of the report shows ([notShown]) is accepted because the app never says
 * such a link is clean, and `HostParityTest` asserts it for every link of every class of that kind. The one exception
 * is [FINAL_DOTS], where a card does show the name. [said]: the issue with which the link's own card tells that it was
 * not read, for the classes where there is one.
 */
internal enum class HostParity(
    val notShown: Boolean = false,
    val said: String? = null,
) {
    /** Both open the same host, or both none. */
    SAME,

    /** One opens a host the other does not: Important, to the director. */
    DIFFERENT,

    /** The engine read other links in the text, or cut it; the browser's host, if it has one, is on some card. */
    NOT_ONE_ITEM,

    /** As [NOT_ONE_ITEM], but Chromium opens a host that is on none of the cards, which show others. */
    HOST_NOT_SHOWN(notShown = true),

    /**
     * Chromium keeps two or more final dots of a name, and a card shows the same name without them: apart from the
     * dots nothing differs (docs/formats.md, «Comprobador»). The name shown is the one opened: it may be clean.
     */
    FINAL_DOTS,

    /** The report has not one card with a host (it may have no card at all), and Chromium opens one. */
    NO_HOST_READ(notShown = true),

    /**
     * The engine refused with `bad_host`: a host the URL Standard takes and DNS does not (docs/formats.md,
     * «Comprobador»). It names no host, so there is nothing to compare.
     */
    NOT_A_DNS_NAME(notShown = true, said = "bad_host"),

    /**
     * One of [REFUSED_LINKS], and the engine read no host, with `unparsable`: the URL Standard refuses the link and
     * Chromium gives a host. Any other link that Chromium reads and the engine does not is [DIFFERENT].
     */
    REFUSED_BY_THE_STANDARD(notShown = true, said = "unparsable"),

    /**
     * [ENCODED_BAR_LINK], which the engine did not read, and [ENCODED_BAR_HOST]: a Chromium from before the URL
     * Standard forbade `|` in a host keeps it encoded. Seen with WebView 113; from 124 on both refuse the link. With
     * any other host of Chromium's the link is [DIFFERENT].
     */
    ENCODED_BAR(notShown = true, said = "unparsable"),
    ;

    /**
     * Whether a link of this class is told as clean, by the [result] of its report or by one of its [cards]. The cards
     * of [HOST_NOT_SHOWN] are of other hosts, and each is true of its own: there only the result tells.
     */
    fun saidClean(
        result: CheckHeading,
        cards: List<CheckHeading>,
    ): Boolean = result == CheckHeading.NO_MATCH || (this != HOST_NOT_SHOWN && CheckHeading.NO_MATCH in cards)

    companion object {
        /**
         * Exactly the links of `HostParityTest` (the corpus and the mutations of its seed) that the URL Standard
         * refuses and Chromium takes: a space in the name, or an IPv4 with a leading zero inside an IPv6. Seen with
         * WebView 124, 145 and 149.
         */
        val REFUSED_LINKS: Set<String> =
            setOf(
                "hTtp://[::01.2.3.4]/",
                "httPs://exa%20mple.test/",
                "http://[::01.2.3.4]/",
                "httpS://exa%20mple.test/",
                "https://\\exa%20mple.test/",
                "https://eXa%20mple.test./",
                "https://eXa%20mple.te\u3002st/",
                "https://exa%20Mple.test/",
                "https://exa%20mpLe.test./",
                "https://exa%20mple.t%7a\\est/",
                "https://exa%20mple.teSt./",
                "https://exa%20mple.te\\s%f3t/",
                "https://exa%20mple.test/",
                "https://exa%20mple.test/%b8",
            )

        /** The one link of `HostParityTest` with an encoded bar in its host, exactly as the seed makes it. */
        const val ENCODED_BAR_LINK = "HTTPS://WWW.Banco.Example.%7cejemplo.test"
        const val ENCODED_BAR_HOST = "www.banco.example.%7Cejemplo.test"

        /**
         * [items] is how many links the engine's report has, [text], [engine] and [issues] the first one's text, host
         * and issues, and [hosts] the hosts of all its cards; [chromium] is the browser's host or null. Brackets of an
         * IPv6 and one final dot (which the engine drops, `host_corpus.tsv`) are left out of the comparison.
         */
        @Suppress("LongParameterList") // The two sides of one comparison, as each parser gave them.
        fun of(
            link: String,
            items: Int,
            text: String?,
            engine: String?,
            hosts: List<String>,
            issues: List<String>,
            chromium: String?,
        ): HostParity {
            val onlyChromium = hosts.isEmpty() && chromium != null
            val unread = text == link && engine == null && "unparsable" in issues
            return when {
                unread && chromium != null -> if (onlyChromium) ofUnread(link, chromium) else DIFFERENT
                onlyFinalDots(hosts, chromium) -> FINAL_DOTS
                items != 1 || text != link -> ofSeveral(hosts, chromium)
                onlyChromium && "bad_host" in issues -> NOT_A_DNS_NAME
                engine?.let(::plain) == chromium?.let(::plain) -> SAME
                else -> DIFFERENT
            }
        }

        /** A report that is not one card of the whole link: whether one of its [hosts] is the one Chromium opens. */
        private fun ofSeveral(
            hosts: List<String>,
            chromium: String?,
        ): HostParity =
            when {
                chromium == null || hosts.any { plain(it) == plain(chromium) } -> NOT_ONE_ITEM
                hosts.isEmpty() -> NO_HOST_READ
                else -> HOST_NOT_SHOWN
            }

        /** Whether [chromium] is one of [hosts] with two or more final dots, and nothing else. */
        private fun onlyFinalDots(
            hosts: List<String>,
            chromium: String?,
        ): Boolean = chromium != null && chromium.endsWith("..") && chromium.trimEnd('.') in hosts

        /** A [link] the engine says it could not read, with no host anywhere, and Chromium opens at [chromium]. */
        private fun ofUnread(
            link: String,
            chromium: String,
        ): HostParity =
            when {
                link in REFUSED_LINKS -> REFUSED_BY_THE_STANDARD
                link == ENCODED_BAR_LINK && chromium == ENCODED_BAR_HOST -> ENCODED_BAR
                else -> DIFFERENT
            }

        private fun plain(host: String): String = host.removeSuffix(".").removeSurrounding("[", "]")
    }
}
