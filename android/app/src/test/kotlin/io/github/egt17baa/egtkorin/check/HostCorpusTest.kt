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
