// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Intent
import android.provider.Settings
import androidx.activity.ComponentDialog
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isHeading
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/** The warning before the steps that can be noticed, on the details screen (`launch` is a recording fake). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class SafetyWarningScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val pkg = "com.example.app"
    private val launched = mutableListOf<Intent>()
    private var state by mutableStateOf(AppDetailState())
    private var shownPackage by mutableStateOf(pkg)

    private fun string(id: Int): String = RuntimeEnvironment.getApplication().getString(id)

    /** The state of [name], which has the administrator and the accessibility access on. */
    private fun stateOf(
        verdict: AppVerdict,
        name: String = pkg,
    ) = AppDetailState(
        packageName = name,
        loaded = true,
        row = scanRow(name, verdict),
        capabilities = ActiveCapabilities(setOf(name), setOf(name), emptySet()),
    )

    private fun content(): @Composable () -> Unit =
        { AuroraTheme { AppDetailScreen(state, shownPackage, AppDetailActions(launch = { launched += it })) } }

    private fun show(verdict: AppVerdict) {
        state = stateOf(verdict)
        rule.setContent(content())
    }

    private fun tap(label: Int) {
        rule.onNode(hasScrollAction()).performScrollToNode(hasText(string(label)))
        rule.onNode(hasText(string(label)) and hasClickAction()).performScrollTo().performClick()
    }

    private fun inDialog(id: Int) = rule.onNode(hasText(string(id)) and hasAnyAncestor(isDialog()))

    private fun dialogs() = rule.onAllNodes(isDialog()).fetchSemanticsNodes().size

    /** The texts of the open dialog that are not buttons, in the order in which they are laid out. */
    private fun paragraphs(): List<String> =
        rule
            .onAllNodes(hasAnyAncestor(isDialog()), useUnmergedTree = true)
            .fetchSemanticsNodes()
            .filter { SemanticsProperties.Text in it.config }
            .map { it.config[SemanticsProperties.Text].joinToString("") }

    private val common =
        listOf(
            R.string.apps_safety_emergency,
            R.string.apps_safety_notice,
            R.string.apps_safety_evidence,
            R.string.apps_safety_passwords,
            R.string.apps_safety_other_ways,
            R.string.apps_safety_company,
            R.string.apps_safety_no_hurry,
            R.string.apps_safety_016,
            R.string.apps_safety_017,
            R.string.apps_safety_footer,
        )

    /** Each button: its label, the warning's title, its own button and the action it launches. */
    private val steps =
        listOf(
            Step(
                R.string.apps_action_admin_settings,
                R.string.apps_safety_title_settings,
                R.string.apps_settings_safety_confirm,
                Settings.ACTION_SECURITY_SETTINGS,
            ),
            Step(
                R.string.apps_action_accessibility_settings,
                R.string.apps_safety_title_settings,
                R.string.apps_settings_safety_confirm,
                Settings.ACTION_ACCESSIBILITY_SETTINGS,
            ),
            Step(
                R.string.apps_action_uninstall,
                R.string.apps_uninstall_safety_title,
                R.string.apps_uninstall_safety_confirm,
                Intent.ACTION_DELETE,
            ),
            Step(
                R.string.apps_action_app_settings,
                R.string.apps_safety_title_settings,
                R.string.apps_settings_safety_confirm,
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            ),
        )

    private class Step(
        val label: Int,
        val title: Int,
        val confirm: Int,
        val action: String,
    )

    @Test
    fun every_verdict_shows_the_whole_text_in_order_before_every_step() {
        show(AppVerdict.HIGH)
        for (verdict in AppVerdict.entries - AppVerdict.LOW) {
            state = stateOf(verdict)
            val known = verdict == AppVerdict.KNOWN_MALWARE
            val first = if (known) R.string.apps_safety_first_malware else R.string.apps_safety_first_other
            for (step in steps) {
                tap(step.label)
                val texts = listOf(step.title, first) + common + listOf(R.string.apps_safety_keep, step.confirm)
                assertEquals("$verdict/${string(step.label)}", texts.map(::string), paragraphs())
                assertEquals("nothing launched before the choice", 0, launched.size)
                inDialog(R.string.apps_safety_keep).performClick()
                assertEquals("«Mantener por ahora» launches nothing", 0, launched.size)
                tap(step.label)
                inDialog(step.confirm).performClick()
                assertEquals(step.action, launched.single().action)
                assertEquals("closed after the choice", 0, dialogs())
                launched.clear()
            }
        }
    }

    @Test
    fun a_complete_low_risk_removes_at_once_but_the_accesses_still_warn() {
        show(AppVerdict.LOW)
        for (step in steps.take(2)) {
            tap(step.label)
            assertEquals(string(step.label), 0, launched.size)
            inDialog(R.string.apps_safety_keep).performClick()
        }
        for (step in steps.drop(2)) {
            tap(step.label)
            assertEquals(step.action, launched.single().action)
            assertEquals(0, dialogs())
            launched.clear()
        }
    }

    @Test
    fun the_link_of_a_complete_low_risk_opens_the_same_text_and_leads_nowhere() {
        show(AppVerdict.LOW)
        tap(R.string.apps_safety_link)

        val texts = listOf(R.string.apps_uninstall_safety_title, R.string.apps_safety_first_other) + common
        assertEquals((texts + R.string.action_dismiss).map(::string), paragraphs())
        inDialog(R.string.action_dismiss).performClick()
        assertEquals(0, dialogs())
        assertEquals(0, launched.size)
    }

    @Test
    fun the_link_is_only_there_when_a_step_opens_with_no_warning() {
        show(AppVerdict.HIGH)
        for (verdict in AppVerdict.entries) {
            state = stateOf(verdict)
            rule.onNode(hasScrollAction()).performScrollToNode(hasText(string(R.string.apps_action_uninstall)))
            val links = rule.onAllNodes(hasText(string(R.string.apps_safety_link))).fetchSemanticsNodes().size
            assertEquals("$verdict", if (verdict == AppVerdict.LOW) 1 else 0, links)
        }
    }

    @Test
    fun going_back_closes_the_warning_and_launches_nothing() {
        show(AppVerdict.HIGH)
        for (step in steps) {
            tap(step.label)
            assertEquals(1, dialogs())
            val dialog = ShadowDialog.getLatestDialog() as ComponentDialog
            rule.runOnUiThread { dialog.onBackPressedDispatcher.onBackPressed() }
            assertEquals(0, dialogs())
        }
        assertEquals(0, launched.size)
    }

    @Test
    fun turning_the_phone_keeps_the_warning_open_and_launches_nothing() {
        state = stateOf(AppVerdict.HIGH)
        val tester = StateRestorationTester(rule)
        tester.setContent(content())
        for (step in steps) {
            tap(step.label)
            tester.emulateSavedInstanceStateRestore()
            inDialog(step.title).assertExists()
            assertEquals(0, launched.size)
            inDialog(R.string.apps_safety_keep).performClick()
        }
    }

    @Test
    fun a_warning_open_for_an_app_is_not_carried_to_another() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        assertEquals(1, dialogs())
        shownPackage = "com.example.other" // An alert was opened: for a moment the state is still the first app's.
        rule.waitForIdle()
        state = stateOf(AppVerdict.HIGH, "com.example.other")
        rule.waitForIdle()
        assertEquals(0, dialogs())
    }

    @Test
    fun a_warning_already_open_stays_when_the_risk_turns_out_low() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        state = stateOf(AppVerdict.LOW)
        rule.waitForIdle()
        inDialog(R.string.apps_uninstall_safety_title).assertExists()
        assertEquals(0, launched.size)
    }

    @Test
    fun the_title_is_the_only_heading_and_comes_first() {
        show(AppVerdict.HIGH)
        for (step in steps) {
            tap(step.label)
            rule.onNode(isHeading() and hasAnyAncestor(isDialog())).assertExists()
            inDialog(step.title).assert(isHeading())
            assertEquals(string(step.title), paragraphs().first())
            inDialog(R.string.apps_safety_keep).performClick()
        }
    }

    @Test
    fun the_button_that_goes_on_looks_like_the_one_that_keeps() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        val keep = style(inDialog(R.string.apps_safety_keep))
        assertEquals(keep, style(inDialog(R.string.apps_uninstall_safety_confirm)))
    }

    private fun style(node: SemanticsNodeInteraction) =
        mutableListOf<TextLayoutResult>()
            .also { results -> node.performSemanticsAction(SemanticsActions.GetTextLayoutResult) { it(results) } }
            .single()
            .layoutInput.style

    /** With the largest font, on a small screen: all the text can be scrolled to, and both buttons can be tapped. */
    private fun everythingIsReachable() {
        show(AppVerdict.HIGH)
        for (step in steps) {
            tap(step.label)
            for (id in listOf(R.string.apps_safety_first_other) + common) {
                inDialog(id).performScrollTo().assertIsDisplayed()
            }
            for (id in listOf(R.string.apps_safety_keep, step.confirm)) assertWhole(inDialog(id))
            inDialog(R.string.apps_safety_keep).performClick()
            assertEquals(0, launched.size)
            tap(step.label)
            inDialog(step.confirm).performClick()
            assertEquals(step.action, launched.single().action)
            launched.clear()
        }
        state = stateOf(AppVerdict.LOW)
        tap(R.string.apps_safety_link)
        inDialog(R.string.apps_safety_footer).performScrollTo().assertIsDisplayed()
        assertWhole(inDialog(R.string.action_dismiss))
        inDialog(R.string.action_dismiss).performClick()
        assertEquals(0, dialogs())
    }

    /** Nothing of the button is cut off by the dialog. */
    private fun assertWhole(node: SemanticsNodeInteraction) {
        node.assertIsDisplayed().assertHeightIsAtLeast(48.dp)
        val semantics = node.fetchSemanticsNode()
        val seen = semantics.boundsInRoot
        assertEquals(semantics.size.height.toFloat(), seen.height, 1f)
        assertEquals(semantics.size.width.toFloat(), seen.width, 1f)
        val screen = RuntimeEnvironment.getApplication().resources.displayMetrics
        assertTrue("$seen", seen.top >= 0 && seen.bottom <= screen.heightPixels && seen.right <= screen.widthPixels)
    }

    @Test
    @Config(qualifiers = "es-w320dp-h480dp", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE) // Real text measurement: lines wrap as on a device.
    fun with_the_largest_font_everything_is_reachable_in_spanish() = everythingIsReachable()

    @Test
    @Config(qualifiers = "en-w320dp-h480dp", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun with_the_largest_font_everything_is_reachable_in_english() = everythingIsReachable()

    @Test
    @Config(qualifiers = "es-w480dp-h320dp-land", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun with_the_largest_font_everything_is_reachable_lying_down_in_spanish() = everythingIsReachable()

    @Test
    @Config(qualifiers = "en-w480dp-h320dp-land", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun with_the_largest_font_everything_is_reachable_lying_down_in_english() = everythingIsReachable()
}
