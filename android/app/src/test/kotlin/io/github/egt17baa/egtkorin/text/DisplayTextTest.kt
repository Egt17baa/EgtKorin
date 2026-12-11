// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.text

import io.github.egt17baa.egtkorin.apps.AlertPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Plan 5b §6, «Resto de CRY-018»: one cleaner for labels and file names, and the mixed-script mark. */
class DisplayTextTest {
    @Test
    fun latin_cyrillic_in_one_word_is_flagged() {
        // «Pаypal» with a Cyrillic а (U+0430).
        assertTrue(DisplayText.mixesScripts("Pаypal"))
        assertTrue(DisplayText.mixesScripts("My Pаypal app"))
    }

    @Test
    fun greek_omicron_in_latin_word_is_flagged() {
        // «Gοogle» with a Greek omicron (U+03BF).
        assertTrue(DisplayText.mixesScripts("Gοogle"))
    }

    @Test
    fun japanese_kana_with_han_not_flagged() {
        assertFalse(DisplayText.mixesScripts("漫画アプリ"))
        assertFalse(DisplayText.mixesScripts("ひらがなカタカナ漢字"))
    }

    @Test
    fun korean_hangul_with_han_not_flagged() {
        assertFalse(DisplayText.mixesScripts("韓國어"))
        assertFalse(DisplayText.mixesScripts("카카오톡"))
    }

    @Test
    fun digits_and_emoji_not_flagged() {
        assertFalse(DisplayText.mixesScripts("App2024😀!"))
        assertFalse(DisplayText.mixesScripts("Тест123"))
        assertFalse(DisplayText.mixesScripts("Café"))
        assertFalse(DisplayText.mixesScripts("é"))
        assertFalse(DisplayText.mixesScripts(""))
        assertFalse(DisplayText.mixesScripts("   "))
    }

    @Test
    fun two_words_in_two_scripts_not_flagged() {
        assertFalse(DisplayText.mixesScripts("Telegram Телеграм"))
        assertFalse(DisplayText.mixesScripts("Line\tマンガ"))
    }

    @Test
    fun latin_with_kana_is_flagged() {
        assertTrue(DisplayText.mixesScripts("LINEマンガ"))
        assertTrue("Latin is never grouped with Han", DisplayText.mixesScripts("A漢"))
        assertTrue("Hangul and kana are two groups", DisplayText.mixesScripts("한カ"))
    }

    @Test
    fun clean_keeps_previous_label_behaviour() {
        assertEquals("Bank", DisplayText.clean("  Ba‮nk ⁦ ", "com.example"))
        assertEquals("My Bank App", DisplayText.clean("My\nBank\t\r\n  App", "com.example"))
        assertEquals("ab", DisplayText.clean("a\u0000\u0007b‎‏", "com.example"))
        assertEquals("com.example", DisplayText.clean(" ‮\n\t ", "com.example"))
        assertEquals("com.example", DisplayText.clean("", "com.example"))

        val long = DisplayText.clean("x".repeat(100), "com.example")
        assertEquals(40, long.codePointCount(0, long.length))
        assertTrue(long.endsWith("…"))
        // Characters, not UTF-16 units: an emoji counts once and is never cut in half.
        val emoji = DisplayText.clean("😀".repeat(50), "com.example")
        assertEquals(40, emoji.codePointCount(0, emoji.length))
        assertTrue(emoji.dropLast(1).chunked(2).all { it == "😀" })
        assertEquals("y".repeat(40), DisplayText.clean("y".repeat(40), "com.example"))
    }

    @Test
    fun `clean_keeps_previous_label_behaviour - max is a parameter`() {
        assertEquals("abcd…", DisplayText.clean("abcdefgh", "f", max = 5))
        assertEquals("abcde", DisplayText.clean("abcde", "f", max = 5))
        assertEquals("abc", DisplayText.clean("abc", "f", max = 5))
    }

    @Test
    fun `clean_keeps_previous_label_behaviour - AlertPolicy label delegates`() {
        val inputs = listOf("  Ba‮nk ", "x".repeat(100), "", "Pаypal", "My\nApp")
        inputs.forEach {
            assertEquals(it, DisplayText.clean(it, "com.example"), AlertPolicy.label(it, "com.example"))
        }
    }
}
