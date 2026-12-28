// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.help

import android.graphics.drawable.VectorDrawable
import android.view.View
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.time.LocalDate

/** High enough for the whole list to be composed. */
private const val WHOLE = "h3000dp"

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-$WHOLE")
class ContactsScreenTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private var backs = 0
    private var view: View? = null

    private fun show(
        words: ContactWords,
        fontScale: Float = 1f,
    ) {
        rule.setContent {
            val density = LocalDensity.current
            view = LocalView.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                AuroraTheme { ContactsScreen(words, onBack = { backs++ }) }
            }
        }
        rule.waitForIdle()
    }

    /** Every text on the screen that is not of a button, from top to bottom. */
    private fun shown(): List<String> =
        rule
            .onAllNodes(hasText("", substring = true) and !hasClickAction())
            .fetchSemanticsNodes()
            .sortedBy { it.positionInRoot.y }
            .map { node -> node.config[SemanticsProperties.Text].joinToString() }

    private fun shows(
        words: ContactWords,
        date: String,
    ) {
        show(words)
        val expected = (ContactLine.entries - ContactLine.LEAVE).map { words.texts.getValue(it).replace("%1\$s", date) }
        assertEquals(expected, shown())
        assertTrue("112 goes first, after the title", "112" in shown()[1])
    }

    @Test
    fun every_text_in_its_order_and_the_112_first() = shows(ContactWordsForTests.ES, "27 dic 2026")

    @Test
    @Config(qualifiers = "en-$WHOLE")
    fun every_text_in_english_and_the_numbers_are_for_spain() {
        shows(ContactWordsForTests.EN, "Dec 27, 2026")
        assertTrue(shown().last().startsWith("Contacts for Spain, checked on Dec 27, 2026."))
    }

    @Test
    fun both_languages_give_the_same_numbers() {
        // Only the English gives the age of a minor.
        val numbers = { words: ContactWords, line: ContactLine ->
            val text = words.texts.getValue(line).replace(Regex("%1.s|under 18"), "")
            Regex("""\d[\d :]*\d""").findAll(text).toList().map { it.value }
        }
        ContactLine.entries.forEach {
            assertEquals("$it", numbers(ContactWordsForTests.ES, it), numbers(ContactWordsForTests.EN, it))
        }
    }

    @Test
    fun nothing_can_be_tapped_but_back_and_leave() {
        show(ContactWordsForTests.ES)
        val buttons = rule.onAllNodes(hasClickAction()).fetchSemanticsNodes()
        assertEquals(
            setOf("‹ Atrás", "Salir ya"),
            buttons.map { it.config[SemanticsProperties.Text].joinToString() }.toSet(),
        )
        assertEquals(2, buttons.size)
        rule.onNodeWithText("‹ Atrás").performClick()
        rule.runOnIdle {
            assertEquals(1, backs)
            assertFalse(rule.activity.isFinishing)
        }
        rule.onNodeWithText("Salir ya").performClick()
        rule.runOnIdle { assertTrue(rule.activity.isFinishing) }
        assertEquals(1, backs)
    }

    @Test
    fun no_link_and_no_log_in_the_code_of_the_help() {
        val files = File("src/main/kotlin/io/github/egt17baa/egtkorin/ui/help").walk().filter { it.isFile }.toList()
        assertTrue(files.isNotEmpty())
        files.forEach { file ->
            val code = file.readText()
            listOf("tel:", "mailto:", "http", "safeLog", "Log.", "Intent").forEach {
                assertFalse("${file.name}: $it", it in code)
            }
        }
    }

    @Test
    fun the_day_of_the_check_is_fixed() {
        assertEquals(LocalDate.of(2026, 12, 27), CONTACTS_CHECKED)
    }

    @Test
    fun the_screen_is_a_discreet_one() {
        show(ContactWordsForTests.ES)
        rule.runOnIdle { assertEquals(true, view?.isAccessibilityDataSensitive) }
    }

    @Test
    @Config(qualifiers = "es-w320dp-h480dp")
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun both_buttons_fit_with_large_text() = bothButtonsFit(ContactWordsForTests.ES, "‹ Atrás")

    @Test
    @Config(qualifiers = "en-w320dp-h480dp")
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun both_buttons_fit_with_large_text_in_english() = bothButtonsFit(ContactWordsForTests.EN, "‹ Back")

    private fun bothButtonsFit(
        words: ContactWords,
        backLabel: String,
    ) {
        show(words, fontScale = 2f)
        val leaveLabel = words.texts.getValue(ContactLine.LEAVE)
        val back = rule.onNodeWithText(backLabel).assertIsDisplayed().assertHeightIsAtLeast(48.dp)
        val leave = rule.onNodeWithText(leaveLabel).assertIsDisplayed().assertHeightIsAtLeast(48.dp)
        val title = rule.onAllNodes(isHeading()).onFirst().fetchSemanticsNode()
        val (first, last) = listOf(back, leave).map { it.fetchSemanticsNode().boundsInRoot }
        assertTrue("$first $last", first.right <= last.left)
        assertTrue("$last ${title.boundsInRoot}", last.bottom <= title.boundsInRoot.top)
    }

    /** The way out is the first thing that a screen reader finds, and it can go from one part to the next. */
    @Test
    fun a_screen_reader_finds_the_way_out_first_and_both_headings() {
        show(ContactWordsForTests.ES)
        val leave = rule.onNodeWithText("Salir ya").fetchSemanticsNode()
        assertEquals(-1f, leave.config[SemanticsProperties.TraversalIndex])
        rule.onNodeWithText("A quién llamar").assert(isHeading())
        rule.onNodeWithText("Más recursos").assert(isHeading())
    }

    @Test
    fun a_text_that_is_missing_is_refused() {
        val texts = ContactWordsForTests.ES.texts
        val refused = { t: Map<ContactLine, String> ->
            runCatching { ContactWords(t) }.exceptionOrNull() is IllegalArgumentException
        }
        assertFalse(refused(texts))
        ContactLine.entries.forEach { assertTrue("$it", refused(texts - it)) }
        assertTrue("no place for the date", refused(texts + (ContactLine.FOOTER to "Teléfonos de España.")))
    }

    @Test
    fun the_lifebuoy_is_a_vector_of_24_dp() {
        val icon = rule.activity.getDrawable(R.drawable.ic_lifebuoy)
        val side = (24 * rule.activity.resources.displayMetrics.density).toInt()
        assertTrue(icon is VectorDrawable)
        assertEquals(side to side, icon?.intrinsicWidth to icon?.intrinsicHeight)
    }
}
