// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.apps.isAppRow
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.report.ReportActions
import io.github.egt17baa.egtkorin.report.ReportSaves
import io.github.egt17baa.egtkorin.report.ReportScreen
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * What the emulator's tests look for from home to the report, on the nodes that the real screens give an accessibility
 * service: each thing that they find, and each that they tap by the node that holds it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "en-w400dp-h5000dp") // Tall enough to compose each screen whole.
class ReadByAServiceTest {
    @get:Rule
    val rule = createComposeRule()

    private val done = mutableListOf<String>()

    private fun string(
        id: Int,
        vararg args: Any,
    ): String = RuntimeEnvironment.getApplication().getString(id, *args)

    private fun provider() = (rule.onRoot().fetchSemanticsNode().root as ViewRootForTest).view.accessibilityNodeProvider

    /** Every node of the screen, with what a service is given of it. */
    private fun nodes(): List<Pair<SemanticsNode, AccessibilityNodeInfo>> {
        val every = rule.onAllNodes(SemanticsMatcher("any") { true }, useUnmergedTree = true).fetchSemanticsNodes()
        return every.mapNotNull { node -> infoOf(node)?.let { node to it } }
    }

    private fun infoOf(node: SemanticsNode) = provider().createAccessibilityNodeInfo(node.id)

    private fun show(content: @Composable () -> Unit) {
        rule.setContent { AuroraTheme { content() } }
        rule.waitForIdle()
    }

    private fun assertSays(id: Int) = assertTrue(string(id), nodes().any { it.second.text?.toString() == string(id) })

    /** Taps the first node with the text, or the one that holds it. */
    private fun tap(id: Int) = tap(nodes().first { it.second.text?.toString() == string(id) }.first)

    private fun tap(node: SemanticsNode) {
        val target = generateSequence(node) { it.parent }.first { infoOf(it)?.isClickable == true }
        rule.runOnUiThread { provider().performAction(target.id, AccessibilityNodeInfo.ACTION_CLICK, null) }
    }

    private fun row(
        name: String,
        label: String,
    ) = AppRow(name, label, AppVerdict.LOW, ScanStatus.COMPLETE, 0, false, false, watchState = WatchState.KNOWN)

    @Test
    fun a_row_of_the_list_is_found_by_its_framed_name_and_opens_its_app() {
        val rows = listOf(row("com.example.a", "Made Up"), row("com.example.b", "Made Up Two"))
        val state = AppListState(loaded = true, main = rows, hashListAt = LIST_AT, nowMs = LIST_AT * 1000)
        show { AppListScreen(state, AppListActions(onOpen = { done += it })) }
        val named = string(R.string.apps_label_named, "Made Up")

        val all = nodes()
        val (node, info) = all.single { isAppRow(named, it.second.contentDescription?.toString()) }

        assertNull("the row has no text of its own", info.text)
        assertTrue("nor is its label the text of another", all.none { it.second.text?.toString() == "Made Up" })
        assertTrue(info.isClickable)
        tap(node)
        assertEquals(listOf("com.example.a"), done)
    }

    @Test
    fun the_details_say_their_title_and_lead_to_the_assistant() {
        val state = AppDetailState(packageName = WATCHED, loaded = true, row = hiddenRow())
        show { AppDetailScreen(state, WATCHED, AppDetailActions(onRemove = { done += "assistant" })) }

        assertSays(R.string.apps_detail_title)
        tap(R.string.removal_title)
        assertEquals(listOf("assistant"), done)
    }

    @Test
    fun the_assistant_says_its_first_step_and_leads_to_the_report() {
        val state = RemovalState(packageName = WATCHED, label = "Made Up")
        show { RemovalAssistantScreen(state, WATCHED, RemovalActions(onReport = { done += "report" })) }

        assertSays(R.string.removal_first_step)
        tap(R.string.report_save)
        assertEquals(listOf("report"), done)
    }

    @Test
    fun the_report_says_what_it_is_before_saving() {
        show { ReportScreen(ReportSaves(), WATCHED, null, ReportActions()) }

        assertSays(R.string.report_before)
    }
}
