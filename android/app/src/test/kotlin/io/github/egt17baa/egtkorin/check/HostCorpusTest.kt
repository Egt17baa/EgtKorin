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
        ) = HostParity.of(link, items, text, engine, issues, chromium)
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
            ) = HostParity.of(link, 1, link, engine, issues, chromium)
            assertEquals(HostParity.REFUSED_BY_THE_STANDARD, of(null, "a.example", listOf("unparsable")))
            assertEquals(HostParity.DIFFERENT, of(null, "a.example", emptyList()))
            assertEquals(HostParity.DIFFERENT, of("b.example", "a.example", listOf("unparsable")))
            assertEquals(HostParity.SAME, of(null, null, listOf("unparsable")))
        }
        assertEquals("comparisons it accepts", 19, compared.count { it in HostParity.REFUSED_LINKS })
    }
}
