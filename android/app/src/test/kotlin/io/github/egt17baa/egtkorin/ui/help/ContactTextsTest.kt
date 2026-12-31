// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.help

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** The texts of the app are the ones of [ContactWordsForTests], line by line: a wrong number is worse than none. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ContactTextsTest {
    private val context: Context = RuntimeEnvironment.getApplication()

    private fun compare(expected: ContactWords) {
        val words = contactWords(context.resources).texts
        for (line in ContactLine.entries) assertEquals("$line", expected.texts[line], words[line])
    }

    @Test
    @Config(qualifiers = "es")
    fun the_spanish_texts_are_the_ones_that_were_checked() = compare(ContactWordsForTests.ES)

    @Test
    @Config(qualifiers = "en")
    fun the_english_texts_are_the_ones_that_were_checked() = compare(ContactWordsForTests.EN)

    /** What the safety warning said before the contacts had their screen, and the numbers it still says. */
    @Test
    fun no_phone_of_the_warning_is_lost() {
        val phones =
            mapOf(
                "112" to ContactLine.EMERGENCY,
                "016:" to ContactLine.VIOLENCE,
                "600 000 016" to ContactLine.VIOLENCE_WHATSAPP,
                "017" to ContactLine.CYBERSECURITY,
                "900 20 20 10" to ContactLine.MINORS,
            )
        for (words in listOf(ContactWordsForTests.ES, ContactWordsForTests.EN)) {
            for ((phone, line) in phones) assertEquals(phone, true, phone in words.texts.getValue(line))
        }
    }
}
