// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** What the engine and the app say of a link: its class with no lists, and the app's result and cards with them. */
internal data class RealReport(
    val parity: HostParity,
    val result: CheckHeading,
    val cards: List<AppAnswer.Card>,
)

private val EXA = AppAnswer.Card("exa", CheckHeading.NO_MATCH)
private val NAME = AppAnswer.Card("mple.test", CheckHeading.NO_MATCH)
private val WHOLE = RealReport(HostParity.HOST_NOT_SHOWN, CheckHeading.NO_MATCH, listOf(EXA, NAME))

/** With a break or a tab inside the name: the only card is of what is before the space. */
private val CUT = RealReport(HostParity.HOST_NOT_SHOWN, CheckHeading.NO_MATCH, listOf(EXA))

/** With a break in the slashes: what is before the space is not read. */
private val UNREAD =
    RealReport(
        HostParity.NO_HOST_READ,
        CheckHeading.UNCHECKED,
        listOf(NAME, AppAnswer.Card(null, CheckHeading.UNCHECKED)),
    )

/** The report of each of [AppAnswer.SPACED_LINKS]: `LinkCheckerHostTest` compares them with the engine's own. */
internal val SPACED_REPORTS: Map<String, RealReport> =
    mapOf(
        "https:\n//exa mple.test/" to UNREAD,
        "https:/\n/exa mple.test/" to UNREAD,
        "https://exa mPle.test/" to WHOLE,
        "https://exa mpLe.test/" to WHOLE,
        "https://exa mple\t.test/" to CUT,
        "https://exa mple.teSt/" to WHOLE,
        "https://exa mple.tes\nt/" to CUT,
        "https://exa mple.tes\tt/" to CUT,
        "https://exa mple.test/" to WHOLE,
        "https://exa mple.test/\u3002" to WHOLE,
    )

/** What the emulator's `HostParityTest` compares, proven on the JVM: the corpus, its mutations and the comparison. */
class HostCorpusTest {
    private val rows =
        HostCorpus.parse(File("../../core/crates/korin-core/tests/data/host_corpus.tsv").readText(Charsets.UTF_8))

    @Test
    fun corpus_reads_as_the_engine_test_reads_it() {
        assertEquals("rows with a host", 31, rows.count { it.host != null })
        assertEquals("rows without one", 32, rows.count { it.host == null })
        assertTrue(HostCorpus.Row("https://banco.example\\@ejemplo.test", "banco.example") in rows)
        assertTrue(HostCorpus.Row(" \u0001\thttps://x.example/ \u0000\n", "x.example") in rows)
        assertTrue(HostCorpus.Row("https://ejemplo\u3002test", "ejemplo.test") in rows)
    }

    /** `HostParityTest` logs a link that differs, so no row may hold a name someone could own. */
    @Test
    fun corpus_has_only_reserved_names() {
        val names = rows.filter { HostCorpus.isWeb(it.link) }.mapNotNull { it.host }
        for (name in names.filter { it.any(Char::isLetter) && '[' !in it }) {
            assertTrue(name, Regex("(.+\\.)?(example|test|localhost)").matches(name))
        }
        val bought = Regex("\\.(com|net|org|es|io)\\b", RegexOption.IGNORE_CASE)
        assertEquals(emptyList<String>(), rows.map { it.link }.filter(bought::containsMatchIn))
    }

    @Test
    fun a_row_it_does_not_know_is_refused() {
        assertThrows(IllegalArgumentException::class.java) { HostCorpus.parse("https://x.example/") }
        assertThrows(IllegalArgumentException::class.java) { HostCorpus.parse("https://x.example/\\q\tx.example") }
    }

    @Test
    fun mutations_are_the_same_for_a_seed_and_cover_every_kind() {
        val bases = rows.map { it.link }.filter(HostCorpus::isWeb)
        val made = HostCorpus.mutations(bases, 2_000, seed = 7)
        assertEquals(made, HostCorpus.mutations(bases, 2_000, seed = 7))
        assertNotEquals(made, HostCorpus.mutations(bases, 2_000, seed = 8))
        assertTrue("every one stays http or https", made.all(HostCorpus::isWeb))
        for (piece in listOf("\\", "@", "%", "\u3002", "\t", "\n", "0x")) {
            assertTrue("«$piece» is inserted: ${made.count { piece in it }}", made.count { piece in it } > 100)
        }
        assertTrue(made.toSet().size > 1_500)
    }

    @Test
    fun a_different_or_a_missing_host_is_a_difference() {
        val link = "https://a.example/"

        fun of(
            engine: String?,
            chromium: String?,
            items: Int = 1,
            text: String? = link,
            issues: List<String> = emptyList(),
            hosts: List<String> = listOfNotNull(engine),
        ) = HostParity.of(link, items, text, engine, hosts, issues, chromium)
        assertEquals(HostParity.SAME, of("a.example", "a.example"))
        assertEquals(HostParity.SAME, of("a.example", "a.example."))
        assertEquals(HostParity.SAME, of("::1", "[::1]"))
        assertEquals(HostParity.SAME, of(null, null, issues = listOf("unparsable")))
        assertEquals(HostParity.DIFFERENT, of("a.example", "b.example"))
        assertEquals(HostParity.DIFFERENT, of("a.example", null))
        assertEquals(HostParity.DIFFERENT, of(null, "a.example"))
        assertEquals(HostParity.DIFFERENT, of("a.example", "b.example", issues = listOf("unparsable")))
        assertEquals(HostParity.DIFFERENT, of(null, "a.example", issues = listOf("unparsable")))
        assertEquals(HostParity.DIFFERENT, of(null, "a.example", items = 2, issues = listOf("unparsable")))
        assertEquals(HostParity.NOT_A_DNS_NAME, of(null, "a..example", issues = listOf("bad_host")))
        assertEquals(HostParity.NOT_ONE_ITEM, of("a.example", "a.example", items = 2))
        assertEquals(HostParity.NOT_ONE_ITEM, of("a.example", null, text = "https://a.example"))
        assertEquals(HostParity.HOST_NOT_SHOWN, of("a.example", "b.example", text = "https://a.example"))
        assertEquals(HostParity.HOST_NOT_SHOWN, of("a.example", "b.example", items = 2))
        assertEquals(HostParity.NOT_ONE_ITEM, of(null, null, items = 0, text = null))
        assertEquals(HostParity.NO_HOST_READ, of(null, "a.example", items = 0, text = null))
        assertEquals(HostParity.NO_HOST_READ, of(null, "a.example", items = 2))
        val two = listOf("b.example", "a.example")
        assertEquals(HostParity.NOT_ONE_ITEM, of(null, "a.example", items = 2, hosts = two))
        assertEquals(HostParity.HOST_NOT_SHOWN, of(null, "a.example", items = 2, hosts = two.take(1)))
    }

    /** A clean result is a clean link in every class; a clean card too, but where it is of another host. */
    @Test
    fun a_clean_result_is_clean_in_every_class() {
        val (clean, caution) = CheckHeading.NO_MATCH to CheckHeading.CAUTION
        for (parity in HostParity.entries) {
            assertTrue("$parity", parity.saidClean(clean, listOf(clean)))
            assertTrue("$parity", parity.saidClean(clean, emptyList()))
            assertTrue("$parity: no links", parity.saidClean(CheckHeading.NOTHING_FOUND, emptyList()))
            assertFalse("$parity", parity.saidClean(caution, listOf(caution)))
            assertEquals("$parity", parity != HostParity.HOST_NOT_SHOWN, parity.saidClean(caution, listOf(clean)))
        }
    }

    /** The one class where a clean link is allowed although the hosts differ: by their final dots and nothing else. */
    @Test
    fun only_final_dots_make_the_class_of_the_final_dots() {
        val link = "https://a.example/"

        fun of(
            hosts: List<String>,
            chromium: String?,
            items: Int = 1,
            text: String = link,
        ) = HostParity.of(link, items, text, hosts.firstOrNull(), hosts, emptyList(), chromium)
        for ((items, text) in listOf(1 to link, 1 to "https://a.example", 2 to link)) {
            assertEquals(HostParity.FINAL_DOTS, of(listOf("a.example"), "a.example..", items, text))
            assertEquals(HostParity.FINAL_DOTS, of(listOf("a.example"), "a.example...", items, text))
            val others =
                listOf(
                    "a.example" to "a.example.",
                    "a.example" to "b.example..",
                    "a.example" to "a..example",
                    "a.example" to "www.a.example..",
                    "a.example" to "example..",
                    "a.example" to ".a.example",
                    "a.example" to "..",
                    "a.example" to null,
                    "a.example.." to "a.example",
                    "a.example" to "a.example..x",
                )
            for ((engine, chromium) in others) {
                val parity = of(listOf(engine), chromium, items, text)
                assertNotEquals("$engine, $chromium, $items items", HostParity.FINAL_DOTS, parity)
            }
        }
        assertEquals(HostParity.NO_HOST_READ, of(emptyList(), "a.example..", items = 2))
    }

    /** The links the standard refuses and Chromium takes are named one by one, and each is still compared. */
    @Test
    fun only_the_named_links_are_refused_by_the_standard() {
        val bases = rows.map { it.link }.filter(HostCorpus::isWeb)
        val compared = bases + HostCorpus.mutations(bases, HostCorpus.MUTATIONS, HostCorpus.SEED)
        for (link in HostParity.REFUSED_LINKS) {
            assertTrue(link, link in compared)

            fun of(
                engine: String?,
                chromium: String?,
                issues: List<String>,
            ) = HostParity.of(link, 1, link, engine, listOfNotNull(engine), issues, chromium)
            assertEquals(HostParity.REFUSED_BY_THE_STANDARD, of(null, "a.example", listOf("unparsable")))
            assertEquals(HostParity.DIFFERENT, of(null, "a.example", emptyList()))
            assertEquals(HostParity.DIFFERENT, of("b.example", "a.example", listOf("unparsable")))
            assertEquals(HostParity.SAME, of(null, null, listOf("unparsable")))
        }
        assertEquals("comparisons it accepts", 19, compared.count { it in HostParity.REFUSED_LINKS })
    }

    /** One link, and only with the host an old Chromium gives it, `%7C` and all. */
    @Test
    fun an_encoded_bar_in_the_host_is_a_class_of_that_link_and_that_host() {
        val bases = rows.map { it.link }.filter(HostCorpus::isWeb)
        val compared = bases + HostCorpus.mutations(bases, HostCorpus.MUTATIONS, HostCorpus.SEED)
        val (link, host) = HostParity.ENCODED_BAR_LINK to HostParity.ENCODED_BAR_HOST
        assertEquals("compared once", 1, compared.count { it == link })

        fun of(
            chromium: String?,
            engine: String? = null,
            of: String = link,
            issues: List<String> = listOf("unparsable"),
        ) = HostParity.of(of, 1, of, engine, listOfNotNull(engine), issues, chromium)
        assertEquals(HostParity.ENCODED_BAR, of(host))
        assertEquals("a current Chromium", HostParity.SAME, of(null))
        assertEquals("another host", HostParity.DIFFERENT, of("www.banco.example"))
        assertEquals("the bar itself", HostParity.DIFFERENT, of("www.banco.example.|ejemplo.test"))
        assertEquals("another link", HostParity.DIFFERENT, of(host, of = "https://www.banco.example.%7cejemplo.test/"))
        assertEquals("not said", HostParity.DIFFERENT, of(host, issues = emptyList()))
        assertEquals("a host of the engine's", HostParity.DIFFERENT, of(host, engine = "www.banco.example"))
    }

    /** What the emulator compares, the corpus and the mutations of its seed. */
    private fun compared(): List<String> {
        val bases = rows.map { it.link }.filter(HostCorpus::isWeb)
        return bases + HostCorpus.mutations(bases, HostCorpus.MUTATIONS, HostCorpus.SEED)
    }

    @Suppress("LongParameterList") // One answer about one link; what a test does not vary has a default.
    private fun answer(
        link: String,
        chromium: String,
        host: String?,
        result: CheckHeading = CheckHeading.NO_MATCH,
        parity: HostParity = HostParity.HOST_NOT_SHOWN,
        heading: CheckHeading = CheckHeading.NO_MATCH,
    ) = AppAnswer.of(link, parity, chromium, result, listOfNotNull(host).map { AppAnswer.Card(it, heading) })

    /** [answer] of a clean report with a clean card of each of [hosts]. */
    private fun answerOf(
        link: String,
        chromium: String,
        hosts: List<String?>,
        parity: HostParity = HostParity.HOST_NOT_SHOWN,
    ): AppAnswer {
        val clean = CheckHeading.NO_MATCH
        return AppAnswer.of(link, parity, chromium, clean, hosts.map { AppAnswer.Card(it, clean) })
    }

    /** Clean is allowed for these links, one by one, and only with the cards that the engine's report has of them. */
    @Test
    fun a_space_in_the_name_is_a_class_of_its_links_and_of_the_host_on_the_card() {
        assertEquals("comparisons it accepts", 11, compared().count { it in AppAnswer.SPACED_LINKS })
        assertEquals("cards of each", AppAnswer.SPACED_LINKS, SPACED_REPORTS.keys)
        assertEquals("with no card of the name", AppAnswer.CUT_LINKS, SPACED_REPORTS.filterValues { it == CUT }.keys)
        for ((link, report) in SPACED_REPORTS) {
            assertTrue(link, link in compared())
            val real = report.cards.map(AppAnswer.Card::host)
            for (chromium in listOf("exa%20mple.test", "e%20xa%20mple.test")) {
                val told = AppAnswer.of(link, report.parity, chromium, report.result, report.cards)
                assertEquals("$link at $chromium", AppAnswer.SPACE_IN_THE_NAME, told)
            }
            for (parity in listOf(HostParity.HOST_NOT_SHOWN, HostParity.NO_HOST_READ)) {
                fun of(
                    chromium: String,
                    hosts: List<String?>,
                ) = answerOf(link, chromium, hosts, parity)
                assertEquals("another card", AppAnswer.CLEAN, of("exa%20mple.test", listOf("exa.test")))
                assertEquals("another name", AppAnswer.CLEAN, of("exa%20www.mple.test", real))
                assertEquals("a card with no host", AppAnswer.CLEAN, of("exa%20mple.test", listOf(null)))
                assertEquals("no card", AppAnswer.CLEAN, of("exa%20mple.test", emptyList()))
                assertEquals("another sign", AppAnswer.CLEAN, of("exa%7Cmple.test", real))
                assertEquals("no space", AppAnswer.CLEAN, of("example.test", real))
                assertEquals("nothing after it", AppAnswer.CLEAN, of("exa%20", real + ""))
            }
            val none = answer(link, "exa%20mple.test", null, CheckHeading.NOTHING_FOUND)
            assertEquals("no links", AppAnswer.CLEAN, none)
        }
        val others = listOf("https://exa%20mple.test/", "https://exa mple.test/a", "https://exa mple%71.te\tst/")
        for (link in others) assertEquals(link, AppAnswer.CLEAN, answer(link, "exa%20mple.test", "mple.test"))
    }

    /** The card of what is before the space is enough only for the three links cut after it, and only alone. */
    @Test
    fun only_a_link_cut_after_the_space_may_have_no_card_of_the_name() {
        val (host, exa) = "exa%20mple.test" to listOf("exa")
        for (link in AppAnswer.SPACED_LINKS - AppAnswer.CUT_LINKS) {
            assertEquals(link, AppAnswer.CLEAN, answerOf(link, host, exa))
        }
        for (link in AppAnswer.CUT_LINKS) {
            val others = listOf(exa + "b.example", exa + exa, exa + null, listOf("exa.test"), listOf("mple.tes"))
            for (hosts in others) assertEquals("$link $hosts", AppAnswer.CLEAN, answerOf(link, host, hosts))
        }
        val notNamed = listOf("https://exa mple.te\nst/", "https://exa mple.tes\tt/a", "https://exa mple.tes\rt/")
        for (link in notNamed) assertEquals(link, AppAnswer.CLEAN, answerOf(link, host, exa))
    }

    /** «No links» is a clean result of whatever Chromium opens, whatever its class, but for the link of the dot. */
    @Test
    fun no_links_is_clean_for_every_link_opened_but_the_dot() {
        val (none, dot) = CheckHeading.NOTHING_FOUND to AppAnswer.DOT_LINK
        assertEquals("compared once", 1, compared().count { it == dot })
        for (parity in HostParity.entries) {
            assertEquals("$parity", AppAnswer.ONLY_A_DOT, answer(dot, ".", null, none, parity))
            assertEquals("$parity", AppAnswer.CLEAN, answer(dot, "a.example", null, none, parity))
            assertEquals("$parity", AppAnswer.CLEAN, answer("https:/\\/\u3002/", ".", null, none, parity))
            assertEquals("$parity", AppAnswer.CLEAN, answer("https://a.example/", "a.example", null, none, parity))
        }
        assertEquals("a result", AppAnswer.CLEAN, answer(dot, ".", "b.example", parity = HostParity.HOST_NOT_SHOWN))
    }

    /** The IPv6 that only Chromium takes: «no links» of it is a failure, and a report not complete is not. */
    @Test
    fun an_ipv6_that_only_chromium_takes_is_never_without_links() {
        val link = AppAnswer.IPV6_LINK
        assertEquals("compared once", 1, compared().count { it == link })

        fun of(result: CheckHeading) = answer(link, "[1:0:2:0:3:0:4:0]", null, result, HostParity.NO_HOST_READ)
        assertEquals(AppAnswer.CLEAN, of(CheckHeading.NOTHING_FOUND))
        assertEquals(AppAnswer.NOT_CLEAN, of(CheckHeading.UNCHECKED))
    }

    /** The links with an address in brackets are not of the corpus, and no clean answer of theirs is accepted. */
    @Test
    fun an_address_in_brackets_is_never_clean_nor_without_links() {
        assertEquals("none is compared twice", 0, compared().count { it in AppAnswer.BRACKET_LINKS })
        assertEquals(6, AppAnswer.BRACKET_LINKS.toSet().size)
        for (link in AppAnswer.BRACKET_LINKS) {
            fun of(
                host: String?,
                result: CheckHeading,
                heading: CheckHeading = result,
            ) = answer(link, "[::1]", host, result, HostParity.NO_HOST_READ, heading)
            assertEquals(AppAnswer.CLEAN, of(null, CheckHeading.NOTHING_FOUND))
            assertEquals(AppAnswer.CLEAN, of("::1", CheckHeading.NO_MATCH))
            assertEquals("a card", AppAnswer.CLEAN, of("::1", CheckHeading.UNCHECKED, CheckHeading.NO_MATCH))
            assertEquals("the card of its user", AppAnswer.CLEAN, of("ana", CheckHeading.NO_MATCH))
            assertEquals(AppAnswer.NOT_CLEAN, of(null, CheckHeading.UNCHECKED))
            assertEquals(AppAnswer.NOT_CLEAN, of("::1", CheckHeading.CAUTION))
        }
    }

    /** A clean card of another host is told apart, and a host that is on a card may be clean. */
    @Test
    fun a_clean_card_of_another_host_is_not_a_clean_link() {
        val link = "https://a.example/"
        val unchecked = CheckHeading.UNCHECKED
        assertEquals(AppAnswer.OTHER_HOST_CLEAN, answer(link, "a.example", "b.example", unchecked))
        assertEquals(AppAnswer.CLEAN, answer(link, "a.example", "b.example"))
        assertEquals(AppAnswer.CLEAN, answer(link, "a.example", "b.example", unchecked, HostParity.NO_HOST_READ))
        assertEquals(AppAnswer.NOT_CLEAN, answer(link, "a.example", "b.example", unchecked, heading = unchecked))
        for (parity in HostParity.entries.filterNot { it.notShown }) {
            assertEquals("$parity", AppAnswer.NOT_CLEAN, answer(link, "a.example", "a.example", parity = parity))
        }
    }

    /**
     * Whatever the report and the browser say: a host of the browser's that is on no card is a difference, or a class
     * whose links `HostParityTest` checks that are never clean; and only that is such a class. The one exception is
     * the name with more final dots.
     */
    @Test
    fun a_host_no_card_shows_is_a_difference_or_a_class_checked_not_to_be_clean() {
        val links = listOf("https://a.example/", HostParity.ENCODED_BAR_LINK, HostParity.REFUSED_LINKS.first())
        val texts = links + null + "https://b.example/"
        val said = listOf(emptyList(), listOf("unparsable"), listOf("bad_host"), listOf("unparsable", "bad_host"))
        // The first card's host, and all of them.
        val hosts =
            listOf(
                null to emptyList(),
                null to listOf("b.example"),
                null to listOf("b.example", "a.example"),
                "a.example" to listOf("a.example"),
                "b.example" to listOf("b.example"),
                "b.example" to listOf("b.example", "a.example"),
            )
        val reports =
            texts.flatMap { text -> said.flatMap { issues -> hosts.map { Triple(text, issues, it) } } }
        val opened = listOf(null, "a.example", "a.example.", "a.example..", HostParity.ENCODED_BAR_HOST)
        val browsers = links.flatMap { link -> opened.map { link to it } }
        val seen = mutableSetOf<HostParity>()

        fun check(
            items: Int,
            browser: Pair<String, String?>,
            report: Triple<String?, List<String>, Pair<String?, List<String>>>,
        ) {
            val (link, chromium) = browser
            val (text, issues, host) = report
            val (engine, all) = host
            val parity = HostParity.of(link, items, text, engine, all, issues, chromium)
            seen += parity
            val notShown = chromium != null && chromium.removeSuffix(".") !in all
            val dots = chromium == "a.example.." && "a.example" in all
            val case = "$items $browser $report: $parity"
            if (parity.notShown) assertTrue(case, notShown)
            if (parity == HostParity.FINAL_DOTS) assertTrue(case, dots)
            if (notShown && !dots) assertTrue(case, parity.notShown || parity == HostParity.DIFFERENT)
        }
        (0..2).forEach { items -> browsers.forEach { browser -> reports.forEach { check(items, browser, it) } } }
        assertEquals("every class was made", HostParity.entries.toSet(), seen)
    }
}
