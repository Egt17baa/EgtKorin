// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** A name that somebody else chose, inside a sentence of EgtKorin ([FileTexts.messageName]). */
class MessageNameTest {
    /** The name between its isolates, which are always there. */
    private fun said(name: String): String {
        val said = FileTexts.messageName(name)
        assertTrue(said, said.startsWith('\u2068') && said.endsWith('\u2069'))
        return said.substring(1, said.length - 1)
    }

    @Test
    fun a_name_cannot_close_the_quotes_and_go_on_as_egtkorin() {
        assertEquals("x' no es nada. 'y", said("x» no es nada. «y"))
        for (quote in "«»‹›≪≫⟪⟫《》“”„‟\"") assertEquals("$quote", "a'b.apk", said("a${quote}b.apk"))
    }

    @Test
    fun direction_marks_go_and_only_our_isolate_stays() {
        val marks = "\u200E\u200F\u061C\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"
        assertEquals("facturafdp.apk", said("factura${marks}fdp.apk"))
        assertEquals("a right-to-left name is kept", "\u05D0\u05D1.apk", said("\u05D0\u05D1.apk"))
    }

    @Test
    fun it_is_one_line() {
        assertEquals("a b c d.apk", said("a\nb\r\nc\u2028\t d.apk"))
    }

    @Test
    fun a_long_name_is_cut_in_the_middle_and_keeps_its_extension() {
        assertEquals("a".repeat(24) + "…" + "a".repeat(11) + ".apk", said("a".repeat(296) + ".apk"))
        assertEquals("not cut", "b".repeat(36) + ".apk", said("b".repeat(36) + ".apk"))
        // Characters outside the basic plane are never cut in half.
        val wide = said("\uD83D\uDE00".repeat(300))
        assertEquals(40, wide.codePointCount(0, wide.length))
        assertTrue(wide.codePoints().noneMatch { it in 0xD800..0xDFFF })
    }

    @Test
    fun only_an_extension_or_nothing() {
        assertEquals(".apk", said(".apk"))
        for (nothing in listOf("", "   ", "\u202E\u200B", "\n")) assertEquals("?", said(nothing))
    }
}
