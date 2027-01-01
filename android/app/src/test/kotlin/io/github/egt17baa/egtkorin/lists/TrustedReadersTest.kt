// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Whoever tells a result by the installed lists reads [trusted]: lists of a key that is revoked count for nothing.
 * [ListsStore.active] is only for what installs them, here. It reads the code as text, without its comments.
 */
class TrustedReadersTest {
    private val root = File("src/main/kotlin/io/github/egt17baa/egtkorin")

    private fun readers(text: String): List<String> {
        val code = COMMENT.replace(text, "")
        return if (STORE in code) code.lines().filter { ACTIVE in it }.map { it.trim() } else emptyList()
    }

    @Test
    fun nobody_else_reads_the_lists_that_may_not_count() {
        val sources = root.walk().filter { it.extension == "kt" && it.parentFile != File(root, "lists") }.toList()
        assertTrue("the sources are read: ${sources.size}", sources.size > MIN_FILES)
        assertTrue("and they name the store", sources.count { STORE in COMMENT.replace(it.readText(), "") } > 2)
        assertEquals(emptyList<Any>(), sources.flatMap { f -> readers(f.readText()).map { f.name to it } })
    }

    @Test
    fun a_reader_is_seen_however_it_is_written() {
        val lines = listOf("lists = lists::active,", "graph.listsStore.active()", "store?.active()", "l.active() ?: x")
        for (line in lines) {
            assertEquals(listOf(line), readers("fun f(lists: ListsStore) {\n  $line\n}"))
        }
        assertEquals(emptyList<String>(), readers("// listsStore.active()\nlistsStore.trusted()\nlists.activeNow"))
        assertEquals("the alerts of a port", emptyList<String>(), readers("port.active()"))
    }

    private companion object {
        const val MIN_FILES = 100
        val STORE = Regex("[lL]istsStore")
        val ACTIVE = Regex("""(?:\.|::)\s*active\b""")
        val COMMENT = Regex("""/\*.*?\*/|//[^\n]*""", RegexOption.DOT_MATCHES_ALL)

        operator fun String.contains(regex: Regex): Boolean = regex.containsMatchIn(this)
    }
}
