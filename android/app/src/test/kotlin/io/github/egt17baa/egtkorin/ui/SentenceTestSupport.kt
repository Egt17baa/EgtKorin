// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

/** A small phone; with [LARGEST_LETTER] and native graphics, the lines wrap as on one. */
internal const val SMALL_PHONE = "w360dp-h640dp"

/** Android's largest font size. */
internal const val LARGEST_LETTER = 2f

/** The one node that holds [text], brought into view: an item of a lazy screen, or a part of a scrolling column. */
internal fun ComposeTestRule.reach(text: String): SemanticsNodeInteraction {
    val has = hasText(text, substring = true)
    val lazy = onAllNodes(hasScrollToNodeAction()).fetchSemanticsNodes().isNotEmpty()
    if (lazy) onNode(hasScrollToNodeAction()).performScrollToNode(has)
    val node = onNodeWithText(text, substring = true)
    return if (lazy) node else node.performScrollTo()
}

/** [text], in [node], is on the screen once, and all its lines are drawn: none cut at its end, side or node. */
internal fun ComposeTestRule.assertWhole(
    text: String,
    node: SemanticsNodeInteraction = reach(text),
): SemanticsNodeInteraction {
    val results = mutableListOf<TextLayoutResult>()
    node.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(results) }
    val layout = results.single()
    // Line by line: a text of one line is as wide as its words, and less than what it was given to be laid out in.
    val past = (0 until layout.lineCount).any { layout.getLineRight(it) > layout.size.width }
    assertFalse("cut: $text", layout.didOverflowHeight || past)
    val drawn = node.fetchSemanticsNode()
    assertTrue("its node is shorter than its lines: $text", drawn.size.height >= layout.size.height)
    val screen = onAllNodes(isRoot()).fetchSemanticsNodes().maxOf { it.size.width }
    val left = drawn.positionInRoot.x
    assertTrue("off the side: $text", left >= 0 && left + drawn.size.width <= screen)
    return node
}

/** The texts composed now, in the order that TalkBack reads them. */
internal fun ComposeTestRule.textsInOrder(): List<String> =
    onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.Text))
        .fetchSemanticsNodes()
        .map { node -> node.config[SemanticsProperties.Text].joinToString("") { it.text } }

/** After the text that holds [first] come at once the ones that hold each of [next], in that order. */
internal fun ComposeTestRule.assertReadNext(
    first: String,
    vararg next: String,
) {
    val texts = textsInOrder()
    val at = texts.indexOfFirst { first in it }
    assertTrue("«$first» is not in $texts", at >= 0)
    next.forEachIndexed { i, text -> assertTrue("$texts", text in texts.getOrNull(at + 1 + i).orEmpty()) }
}

/** Asserts how many of the composed nodes hold [text]. */
internal fun ComposeTestRule.assertSaid(
    times: Int,
    text: String,
) = assertEquals(text, times, textsInOrder().count { text in it })
