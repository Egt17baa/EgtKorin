// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import org.junit.Assert.assertEquals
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
            anyHost: Boolean = engine != null,
        ) = HostParity.of(link, items, text, engine, anyHost, issues, chromium)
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
        assertEquals(HostParity.DIFFERENT, of("a.example", "a.example.."))
        assertEquals(HostParity.NOT_A_DNS_NAME, of(null, "a..example", issues = listOf("bad_host")))
        assertEquals(HostParity.NOT_ONE_ITEM, of("a.example", "a.example", items = 2))
        assertEquals(HostParity.NOT_ONE_ITEM, of("a.example", "b.example", text = "https://a.example"))
        assertEquals(HostParity.NOT_ONE_ITEM, of(null, null, items = 0, text = null))
        assertEquals(HostParity.NO_HOST_READ, of(null, "a.example", items = 0, text = null))
        assertEquals(HostParity.NO_HOST_READ, of(null, "a.example", items = 2))
        assertEquals(HostParity.NOT_ONE_ITEM, of(null, "a.example", items = 2, anyHost = true))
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
            ) = HostParity.of(link, 1, link, engine, engine != null, issues, chromium)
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
        ) = HostParity.of(of, 1, of, engine, engine != null, issues, chromium)
        assertEquals(HostParity.ENCODED_BAR, of(host))
        assertEquals("a current Chromium", HostParity.SAME, of(null))
        assertEquals("another host", HostParity.DIFFERENT, of("www.banco.example"))
        assertEquals("the bar itself", HostParity.DIFFERENT, of("www.banco.example.|ejemplo.test"))
        assertEquals("another link", HostParity.DIFFERENT, of(host, of = "https://www.banco.example.%7cejemplo.test/"))
        assertEquals("not said", HostParity.DIFFERENT, of(host, issues = emptyList()))
        assertEquals("a host of the engine's", HostParity.DIFFERENT, of(host, engine = "www.banco.example"))
    }

    /**
     * Whatever the report and the browser say: no host in the report and one in the browser is a difference, or a
     * class whose links `HostParityTest` checks that are never clean; and only that is such a class.
     */
    @Test
    fun a_host_only_the_browser_has_is_a_difference_or_a_class_checked_not_to_be_clean() {
        val links = listOf("https://a.example/", HostParity.ENCODED_BAR_LINK, HostParity.REFUSED_LINKS.first())
        val texts = links + null + "https://b.example/"
        val said = listOf(emptyList(), listOf("unparsable"), listOf("bad_host"), listOf("unparsable", "bad_host"))
        val hosts = listOf(null to false, null to true, "a.example" to true)
        val reports =
            texts.flatMap { text -> said.flatMap { issues -> hosts.map { Triple(text, issues, it) } } }
        val opened = listOf(null, "a.example", HostParity.ENCODED_BAR_HOST)
        val browsers = links.flatMap { link -> opened.map { link to it } }
        val seen = mutableSetOf<HostParity>()

        fun check(
            items: Int,
            browser: Pair<String, String?>,
            report: Triple<String?, List<String>, Pair<String?, Boolean>>,
        ) {
            val (link, chromium) = browser
            val (text, issues, host) = report
            val (engine, anyHost) = host
            val parity = HostParity.of(link, items, text, engine, anyHost, issues, chromium)
            seen += parity
            val onlyTheBrowser = !anyHost && chromium != null
            val case = "$items $browser $report: $parity"
            if (parity.onlyTheBrowser) assertTrue(case, onlyTheBrowser)
            if (onlyTheBrowser) assertTrue(case, parity.onlyTheBrowser || parity == HostParity.DIFFERENT)
        }
        (0..2).forEach { items -> browsers.forEach { browser -> reports.forEach { check(items, browser, it) } } }
        assertEquals("every class was made", HostParity.entries.toSet(), seen)
    }
}
