// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.ui.theme.AuroraColors
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import io.github.egt17baa.egtkorin.ui.theme.Backdrop
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/** The amber edge and the lifebuoy: who has them, and that nothing is said only with them. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h4000dp")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class WatchCardTest {
    @get:Rule
    val rule = createComposeRule()

    private var row by mutableStateOf<AppScanResultEntity>(scanRow(WATCHED))
    private var backdrop by mutableStateOf(Backdrop.Aurora)

    private fun sheet() =
        rule.setContent {
            AuroraTheme(colors = AuroraColors(backdrop = backdrop)) {
                AppDetailScreen(AppDetailState(packageName = WATCHED, loaded = true, row = row), WATCHED)
            }
        }

    private fun list() =
        rule.setContent {
            AuroraTheme { AppListScreen(AppListState(loaded = true, main = listOf(appRow(row, null)))) }
        }

    /** How many edges and icons are on the screen. */
    private fun marks(): Pair<Int, Int> {
        rule.waitForIdle()
        return rule.onAllNodesWithTag("watch-amber", useUnmergedTree = true).fetchSemanticsNodes().size to
            rule.onAllNodesWithTag("watch-lifebuoy", useUnmergedTree = true).fetchSemanticsNodes().size
    }

    private val alerts = listOf(hiddenRow(), listedRow(), malwareRow().listed())
    private val others =
        listOf(AppVerdict.LOW, AppVerdict.HIGH).map { scanRow(WATCHED, it) } +
            listOf(declaredRow(), capableRow(), malwareRow())

    private fun assertMarks() {
        for (shown in alerts) {
            row = shown
            assertEquals("$shown", 1 to 1, marks())
        }
        for (shown in others) {
            row = shown
            assertEquals("$shown", 0 to 0, marks())
        }
    }

    @Test
    fun hidden_and_listed_have_amber_edge_and_lifebuoy_and_the_rest_neither() {
        sheet()
        assertMarks()
    }

    @Test
    fun the_list_of_apps_marks_the_same_ones() {
        list()
        assertMarks()
    }

    /** The edge is 2 dp of the colour, on the three backdrops. */
    @Test
    fun the_edge_is_drawn_in_the_colour() {
        sheet()
        row = hiddenRow()
        for (shown in Backdrop.entries) {
            backdrop = shown
            rule.waitForIdle()
            val pixels = rule.onNodeWithTag("watch-amber", useUnmergedTree = true).captureToImage().toPixelMap()
            val edge = (0 until 2).map { pixels[it, pixels.height / 2].toArgb() }
            assertEquals("$shown", List(2) { AuroraColors(backdrop = shown).watch.toArgb() }, edge)
        }
    }

    @Test
    fun title_says_it_without_colour_or_icon() {
        rule.setContent { AuroraTheme { WatchCard("Un título", amber = true) { Text("Una frase") } } }
        rule.onNodeWithText("Un título").assert(isHeading())
        val described = SemanticsMatcher.keyIsDefined(SemanticsProperties.ContentDescription)
        val nodes = rule.onAllNodes(described, useUnmergedTree = true).fetchSemanticsNodes()
        assertEquals("the icon is not read", 0, nodes.size)
    }

    @Test
    fun no_text_is_amber() {
        sheet()
        for (shown in Backdrop.entries) {
            backdrop = shown
            val amber = AuroraColors(backdrop = shown).watch
            for (alert in alerts) {
                row = alert
                rule.waitForIdle()
                val texts = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.GetTextLayoutResult), true)
                val count = texts.fetchSemanticsNodes().size
                assertTrue(count > 0)
                for (i in 0 until count) {
                    val layouts = mutableListOf<TextLayoutResult>()
                    texts[i].performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(layouts) }
                    assertTrue(layouts.none { it.layoutInput.style.color == amber })
                }
            }
        }
    }
}

private fun androidx.compose.ui.test.SemanticsNodeInteraction.assert(matcher: SemanticsMatcher) =
    assertTrue(matcher.matches(fetchSemanticsNode()))
