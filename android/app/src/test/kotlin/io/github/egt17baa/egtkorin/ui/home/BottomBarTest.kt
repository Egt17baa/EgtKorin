// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredWidth
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The five tabs at the widths of phones and the letter sizes of the system: whole words, and room for a finger. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w480dp-h900dp")
@GraphicsMode(GraphicsMode.Mode.NATIVE) // Real letter widths.
class BottomBarTest {
    @get:Rule
    val rule = createComposeRule()

    private var width by mutableStateOf(WIDTHS.last())
    private var letter by mutableStateOf(1f)

    private fun show() =
        rule.setContent {
            val density = LocalDensity.current.density
            CompositionLocalProvider(LocalDensity provides Density(density, letter)) {
                Box(Modifier.requiredWidth(width.dp)) {
                    AuroraTheme { HomeScreen(HomeState(filter = FilterState.Off)) }
                }
            }
        }

    private fun tabs(): List<SemanticsNode> =
        rule.onAllNodes(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Tab)).fetchSemanticsNodes()

    private fun SemanticsNode.label() = config[SemanticsProperties.Text].single().text

    private fun SemanticsNode.lines(): TextLayoutResult {
        val out = mutableListOf<TextLayoutResult>()
        config.getOrNull(SemanticsActions.GetTextLayoutResult)?.action?.invoke(out)
        return out.single()
    }

    /** What is wrong with the tabs at each width and letter size. */
    private fun wrong(what: (SemanticsNode, Float) -> Boolean): List<String> =
        WIDTHS.flatMap { w ->
            LETTERS.flatMap { size ->
                width = w
                letter = size
                rule.waitForIdle()
                val shown = tabs()
                assertEquals(5, shown.size)
                shown.filter { what(it, rule.density.density) }.map { "${it.label()} at $w dp x$size" }
            }
        }

    private fun SemanticsNode.broken(): Boolean {
        val text = lines()
        return text.lineCount > 1 || text.getLineRight(0) - text.getLineLeft(0) > size.width
    }

    @Test
    @Config(qualifiers = "es-w480dp-h900dp")
    fun no_label_is_broken_in_spanish() {
        show()
        assertEquals(emptyList<String>(), wrong { tab, _ -> tab.broken() })
    }

    @Test
    fun no_label_is_broken_in_english() {
        show()
        assertEquals(emptyList<String>(), wrong { tab, _ -> tab.broken() })
    }

    @Test
    @Config(qualifiers = "es-w480dp-h900dp")
    fun every_tab_has_room_for_a_finger_inside_the_screen() {
        show()
        val small =
            wrong { tab, density ->
                val screen = tab.root().boundsInRoot
                val tabBounds = tab.boundsInRoot
                val inside = tabBounds.left >= screen.left && tabBounds.right <= screen.right
                tab.size.width < 48 * density || tab.size.height < 48 * density || !inside
            }
        assertEquals(emptyList<String>(), small)
    }

    private fun SemanticsNode.root(): SemanticsNode = generateSequence(this) { it.parent }.last()

    /** One row while the words fit: a second one takes room from the screen. */
    @Test
    @Config(qualifiers = "es-w480dp-h900dp")
    fun the_usual_letter_keeps_one_row() {
        show()
        for (w in WIDTHS.filter { it >= 360 }) {
            for (size in listOf(1f, 1.15f)) {
                width = w
                letter = size
                rule.waitForIdle()
                assertEquals("$w dp x$size", 1, tabs().map { it.boundsInRoot.top }.distinct().size)
            }
        }
    }

    private companion object {
        val WIDTHS = listOf(320, 360, 384, 411)
        val LETTERS = listOf(1f, 1.15f, 1.3f, 1.5f, 1.8f, 2f)
    }
}
