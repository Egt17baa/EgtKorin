// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Intent
import android.provider.Settings
import androidx.activity.ComponentDialog
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredHeight
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.saveable.SaveableStateRegistry
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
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
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.ui.WatchedActivity
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

/** Longer than a second tap of a double tap takes to arrive. */
private const val GO_ON_AFTER_MS = 700L

/** A slow second tap. */
private const val SECOND_TAP_MS = 500L

/** What the button that goes on waits for, counted from the first frame of the warning. */
private const val WAIT_MS = 600L

/** Three lines of text at twice the size, 40 dp each: less than that is not reading, it is guessing. */
private const val READABLE_DP = 120
private const val TWO_LINES_DP = 80

/** The warning before the steps that can be noticed, on the details screen (`launch` is a recording fake). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class SafetyWarningScreenTest {
    @get:Rule
    val rule = createComposeRule()

    private val pkg = "com.example.app"
    private val launched = mutableListOf<Intent>()
    private var contacts = 0
    private var reports = 0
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
        knownLow = verdict == AppVerdict.LOW,
    )

    private fun content(): @Composable () -> Unit =
        {
            val actions =
                AppDetailActions(
                    launch = { launched += it },
                    onContacts = { contacts++ },
                    onReport = { reports++ },
                )
            AuroraTheme { AppDetailScreen(state, shownPackage, actions) }
        }

    private fun show(verdict: AppVerdict) {
        state = stateOf(verdict)
        rule.setContent(content())
    }

    /** The button [label] composed and in sight, with whatever it would open by itself. */
    private fun scrollTo(label: Int) {
        rule.onNode(hasScrollAction() and !hasAnyAncestor(isDialog())).performScrollToNode(hasText(string(label)))
        rule.waitForIdle()
    }

    private fun tap(label: Int) {
        scrollTo(label)
        rule.onNode(hasText(string(label)) and hasClickAction()).performScrollTo().performClick()
    }

    /** The warning's own button, once it has been on screen for long enough to be meant. */
    private fun goOn(label: Int) {
        rule.mainClock.advanceTimeBy(GO_ON_AFTER_MS)
        inDialog(label).performClick()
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
            R.string.apps_safety_anar,
            R.string.apps_safety_calls,
            R.string.contacts_see,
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
                val buttons = listOf(R.string.apps_safety_keep, R.string.action_leave_now, step.confirm)
                val report = listOf(R.string.report_save).filter { step.label == R.string.apps_action_uninstall }
                val texts = listOf(step.title, first) + common + report + buttons
                assertEquals("$verdict/${string(step.label)}", texts.map(::string), paragraphs())
                assertEquals("nothing launched before the choice", 0, launched.size)
                inDialog(R.string.apps_safety_keep).performClick()
                assertEquals("«Mantener por ahora» launches nothing", 0, launched.size)
                tap(step.label)
                goOn(step.confirm)
                assertEquals(step.action, launched.single().action)
                assertEquals("closed after the choice", 0, dialogs())
                launched.clear()
            }
        }
    }

    /**
     * EgtKorin repeats what the app declares; a match with a list goes first, and so does any other declaration. By the
     * settings of the app, which every sheet has: those of a listed app leave uninstalling to the assistant.
     */
    @Test
    fun declared_parental_control_has_its_own_first_sentence() {
        show(AppVerdict.MEDIUM)
        val child = scanRow(pkg, AppVerdict.MEDIUM).copy(monitoringMark = MonitoringMark.CHILD)
        val cases =
            listOf(
                child to R.string.apps_safety_first_parental,
                child.copy(watchLevel = WatchLevel.HIDDEN_ACCESS) to R.string.apps_safety_first_parental,
                child.copy(verdict = AppVerdict.KNOWN_MALWARE) to R.string.apps_safety_first_malware,
                child.copy(stalkerwareMatch = StalkerwareMatch.PAIR) to R.string.apps_safety_first_listed,
                child.copy(monitoringMark = null, stalkerwareMatch = StalkerwareMatch.FILE) to
                    R.string.apps_safety_first_listed,
                child.copy(stalkerwareMatch = StalkerwareMatch.NONE) to R.string.apps_safety_first_parental,
                child.copy(monitoringMark = MonitoringMark.ENTERPRISE) to R.string.apps_safety_first_other,
                child.copy(monitoringMark = MonitoringMark.OTHER) to R.string.apps_safety_first_other,
                child.copy(monitoringMark = null) to R.string.apps_safety_first_other,
            )
        for ((row, first) in cases) {
            state = stateOf(row.verdict).copy(row = row)
            tap(R.string.apps_action_app_settings)
            assertEquals("${row.monitoringMark}/${row.verdict}", string(first), paragraphs()[1])
            inDialog(R.string.apps_safety_keep).performClick()
        }
    }

    @Test
    fun both_lists_give_both_first_sentences_the_spy_one_first() {
        show(AppVerdict.KNOWN_MALWARE)
        val row = scanRow(pkg, AppVerdict.KNOWN_MALWARE).copy(monitoringMark = MonitoringMark.CHILD)
        for (match in listOf(StalkerwareMatch.FILE, StalkerwareMatch.PAIR)) {
            state = stateOf(row.verdict).copy(row = row.copy(stalkerwareMatch = match))
            tap(R.string.apps_action_app_settings)
            val first = listOf(R.string.apps_safety_first_listed, R.string.apps_safety_first_malware)
            val texts = listOf(R.string.apps_safety_title_settings) + first + common
            assertEquals(texts.map(::string), paragraphs().take(texts.size))
            inDialog(R.string.apps_safety_keep).performClick()
        }
    }

    /** Between an update and its analysis the row is of before: what was read just now is what the app declares. */
    @Test
    fun the_first_sentence_uses_the_declaration_read_now() {
        show(AppVerdict.MEDIUM)
        val none = scanRow(pkg, AppVerdict.MEDIUM).copy(monitoringMark = MonitoringMark.NONE)
        val child = none.copy(monitoringMark = MonitoringMark.CHILD)
        val cases =
            listOf(
                Triple(none, MonitoringMark.CHILD, R.string.apps_safety_first_parental),
                Triple(child, MonitoringMark.NONE, R.string.apps_safety_first_other),
                Triple(child, null, R.string.apps_safety_first_parental),
                Triple(
                    none.copy(verdict = AppVerdict.KNOWN_MALWARE),
                    MonitoringMark.CHILD,
                    R.string.apps_safety_first_malware,
                ),
                Triple(
                    none.copy(stalkerwareMatch = StalkerwareMatch.FILE),
                    MonitoringMark.CHILD,
                    R.string.apps_safety_first_listed,
                ),
            )
        for ((row, now, first) in cases) {
            state = stateOf(row.verdict).copy(row = row, facts = liveFacts(pkg).copy(monitoring = now))
            tap(R.string.apps_action_app_settings)
            assertEquals("${row.monitoringMark}/$now/${row.verdict}", string(first), paragraphs()[1])
            inDialog(R.string.apps_safety_keep).performClick()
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
        val buttons = listOf(R.string.report_save, R.string.action_dismiss, R.string.action_leave_now)
        assertEquals((texts + buttons).map(::string), paragraphs())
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

    /** From the warning of a step and from the link: it closes, opens no screen of Android and does not go on. */
    @Test
    fun who_to_call_is_at_the_end_of_the_text_and_launches_nothing() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        inDialog(R.string.contacts_see).performScrollTo().performClick()
        assertEquals(1, contacts)
        assertEquals(0, dialogs())
        state = stateOf(AppVerdict.LOW)
        tap(R.string.apps_safety_link)
        inDialog(R.string.contacts_see).performScrollTo().performClick()
        assertEquals(2, contacts)
        assertEquals(0, dialogs())
        assertEquals(0, launched.size)
    }

    /** After who to call and before «Mantener por ahora»: what is gone with the app can still be kept. */
    @Test
    fun report_is_offered_in_the_warning_before_uninstalling() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        val said = paragraphs()
        val places = listOf(R.string.contacts_see, R.string.report_save, R.string.apps_safety_keep).map { string(it) }
        assertEquals(places, said.filter { it in places })
        inDialog(R.string.report_save).performScrollTo().performClick()
        assertEquals(1, reports)
        assertEquals(0, dialogs())
        assertEquals(0, launched.size)
    }

    /** The warning covers the screen below, which has its own button: this window needs one, that acts the same. */
    @Test
    fun the_app_can_be_left_from_the_warning_and_nothing_is_launched() {
        val activity = Robolectric.buildActivity(WatchedActivity::class.java).setup().get()
        state = stateOf(AppVerdict.HIGH)
        rule.setContent { CompositionLocalProvider(LocalActivity provides activity, content()) }
        tap(R.string.apps_action_uninstall)
        inDialog(R.string.action_leave_now).performClick()
        rule.runOnIdle {
            assertTrue(activity.isFinishing)
            assertEquals("out of the recents", 1, activity.removals)
        }
        assertEquals(0, launched.size)
    }

    @Test
    fun the_warning_is_kept_for_accessibility_tools() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        val window = inDialog(R.string.apps_safety_keep).fetchSemanticsNode().root as ViewRootForTest
        assertTrue(window.view.isAccessibilityDataSensitive)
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

    /** Lying down, the first cards fill the screen and the button that opened the warning is not composed. */
    @Test
    @Config(qualifiers = "es-w400dp-h3000dp")
    fun turning_the_phone_keeps_the_warning_when_its_button_does_not_fit() {
        state = stateOf(AppVerdict.LOW)
        var height by mutableStateOf(3000.dp)
        val tester = StateRestorationTester(rule)
        tester.setContent { Box(Modifier.requiredHeight(height)) { content()() } }
        for ((label, title) in listOf(
            R.string.apps_action_admin_settings to R.string.apps_safety_title_settings,
            R.string.apps_safety_link to R.string.apps_uninstall_safety_title,
        )) {
            rule.onNode(hasText(string(label)) and hasClickAction()).performClick()
            inDialog(title).assertExists()
            height = 200.dp
            tester.emulateSavedInstanceStateRestore()
            rule.onNode(hasText(string(label)) and hasClickAction()).assertDoesNotExist()
            inDialog(title).assertExists()
            closeWithBack()
            height = 3000.dp
            rule.waitForIdle()
            assertEquals("closed for good", 0, dialogs())
        }
        assertEquals(0, launched.size)
    }

    private fun closeWithBack() {
        val dialog = ShadowDialog.getLatestDialog() as ComponentDialog
        rule.runOnUiThread { dialog.onBackPressedDispatcher.onBackPressed() }
        rule.waitForIdle()
    }

    /** An alert opens another app's sheet: the warning goes, and coming back to the first app does not reopen it. */
    @Test
    fun a_warning_open_for_an_app_goes_with_its_sheet_and_does_not_come_back() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        assertEquals(1, dialogs())
        shownPackage = "com.example.other" // For a moment the state is still the first app's.
        rule.waitForIdle()
        assertEquals(0, dialogs())
        state = stateOf(AppVerdict.HIGH, "com.example.other")
        rule.waitForIdle()
        assertEquals(0, dialogs())
        scrollTo(R.string.apps_action_uninstall)
        shownPackage = pkg
        state = stateOf(AppVerdict.HIGH)
        scrollTo(R.string.apps_action_uninstall)
        assertEquals("back on the first app", 0, dialogs())
        assertEquals(0, launched.size)
    }

    @Test
    fun a_warning_goes_with_an_app_that_is_gone_and_does_not_come_back_with_it() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        state = stateOf(AppVerdict.HIGH).copy(row = null)
        rule.waitForIdle()
        assertEquals(0, dialogs())
        state = stateOf(AppVerdict.HIGH)
        scrollTo(R.string.apps_action_uninstall)
        assertEquals("installed again", 0, dialogs())
        assertEquals(0, launched.size)
    }

    @Test
    fun an_open_warning_stays_while_cards_come_in_and_the_row_changes() {
        val pending = stateOf(AppVerdict.HIGH).let { it.copy(row = it.row?.copy(status = ScanStatus.HASHED)) }
        val done = stateOf(AppVerdict.LOW).let { it.copy(row = it.row?.copy(trackers = listOf("admob"))) }
        val changes =
            listOf(
                "the analysis ends low, with a tracker" to done,
                "a message" to pending.copy(message = DetailMessage.RESCAN_FAILED),
                "the row cannot be read" to pending.copy(unreadable = true),
                "all at once" to done.copy(message = DetailMessage.RESCAN_FAILED, unreadable = true),
            )
        state = pending
        rule.setContent(content())
        for ((case, next) in changes) {
            for (step in steps) {
                state = pending
                tap(step.label)
                state = next
                rule.waitForIdle()
                assertEquals("$case/${string(step.label)}", 1, dialogs())
                inDialog(step.title).assertExists()
                assertEquals(case, 0, launched.size)
                inDialog(R.string.apps_safety_keep).performClick()
            }
        }
    }

    /** A second quick tap, on the button that comes up under the finger, does not go on. */
    @Test
    fun a_double_tap_does_not_go_on() {
        show(AppVerdict.HIGH)
        for (step in steps) {
            tap(step.label)
            rule.waitForIdle()
            rule.mainClock.autoAdvance = false
            inDialog(step.confirm).assertIsEnabled().performClick()
            rule.mainClock.advanceTimeByFrame()
            assertEquals("a second tap", 0, launched.size)
            assertEquals(1, dialogs())
            inDialog(step.confirm).performSemanticsAction(SemanticsActions.OnClick)
            rule.mainClock.advanceTimeByFrame()
            assertEquals("a screen reader, as early", 0, launched.size)
            rule.mainClock.advanceTimeBy(SECOND_TAP_MS)
            inDialog(step.confirm).performSemanticsAction(SemanticsActions.OnClick)
            rule.mainClock.advanceTimeByFrame()
            assertEquals("a slow second tap", 0, launched.size)
            rule.mainClock.advanceTimeBy(GO_ON_AFTER_MS)
            inDialog(step.confirm).assertIsEnabled().performSemanticsAction(SemanticsActions.OnClick)
            rule.mainClock.autoAdvance = true
            rule.waitForIdle()
            assertEquals(step.action, launched.single().action)
            launched.clear()
        }
    }

    /** What the phone takes to draw the warning is not time to read it. */
    @Test
    fun the_wait_is_counted_from_the_first_frame() {
        show(AppVerdict.HIGH)
        scrollTo(R.string.apps_action_uninstall)
        rule.mainClock.autoAdvance = false
        rule
            .onNode(hasText(string(R.string.apps_action_uninstall)) and hasClickAction())
            .performSemanticsAction(SemanticsActions.OnClick)
        while (dialogs() == 0) rule.mainClock.advanceTimeByFrame()
        rule.mainClock.advanceTimeBy(WAIT_MS, ignoreFrameDuration = true)
        inDialog(R.string.apps_uninstall_safety_confirm).performSemanticsAction(SemanticsActions.OnClick)
        assertEquals("not yet", 0, launched.size)
        rule.mainClock.advanceTimeByFrame()
        rule.mainClock.advanceTimeByFrame()
        inDialog(R.string.apps_uninstall_safety_confirm).performSemanticsAction(SemanticsActions.OnClick)
        assertEquals(1, launched.size)
        rule.mainClock.autoAdvance = true
    }

    /**
     * Android ended the process with the warning open and brings the screen back: its row takes a moment to be read,
     * and the first read may fail. Neither says that the app is gone.
     */
    @Test
    fun a_warning_restored_before_its_row_is_read_comes_back() {
        val notYet = AppDetailState(packageName = pkg)
        val firsts =
            mapOf(
                "nothing read" to listOf(AppDetailState(), notYet),
                "the first read fails" to listOf(notYet, notYet.copy(loaded = true, unreadable = true)),
            )
        state = stateOf(AppVerdict.HIGH)
        val tester = StateRestorationTester(rule)
        tester.setContent(content())
        for ((case, first) in firsts) {
            tap(R.string.apps_action_uninstall)
            rule.runOnIdle { state = first[0] }
            tester.emulateSavedInstanceStateRestore()
            for (next in first) {
                state = next
                rule.waitForIdle()
                assertEquals(case, 0, dialogs())
            }
            state = stateOf(AppVerdict.HIGH)
            rule.waitForIdle()
            inDialog(R.string.apps_uninstall_safety_title).assertExists()
            inDialog(R.string.apps_safety_keep).performClick()
        }
        assertEquals(0, launched.size)
    }

    /** The app was updated with the warning open, and this version has no such step: nothing opens, nothing breaks. */
    @Test
    fun a_saved_step_that_this_version_does_not_know_opens_nothing() {
        state = stateOf(AppVerdict.HIGH)
        var registry by mutableStateOf<SaveableStateRegistry?>(SaveableStateRegistry(null) { true })
        rule.setContent {
            registry?.let { CompositionLocalProvider(LocalSaveableStateRegistry provides it, content()) }
        }
        for ((name, opens) in listOf(NoticeableStep.UNINSTALL.name to 1, "A_STEP_OF_ANOTHER_VERSION" to 0)) {
            tap(R.string.apps_action_uninstall)
            val saved = rule.runOnIdle { checkNotNull(registry).performSave() }
            rule.runOnIdle { registry = null }
            rule.runOnIdle { registry = SaveableStateRegistry(saved.mapValues { renamed(it.value, name) }) { true } }
            rule.waitForIdle()
            assertEquals(name, opens, dialogs())
            if (opens == 1) inDialog(R.string.apps_safety_keep).performClick()
        }
        assertEquals(0, launched.size)
    }

    /** What was saved, with the step called [name]. */
    private fun renamed(
        saved: List<Any?>,
        name: String,
    ): List<Any?> =
        saved.map { value ->
            when (value) {
                is List<*> -> renamed(value, name)
                is MutableState<*> -> mutableStateOf(renamed(listOf(value.value), name).single())
                NoticeableStep.UNINSTALL.name -> name
                else -> value
            }
        }

    /** Keeping is never held back: only going on is. */
    @Test
    fun the_warning_can_be_closed_at_once() {
        show(AppVerdict.HIGH)
        tap(R.string.apps_action_uninstall)
        rule.waitForIdle()
        rule.mainClock.autoAdvance = false
        inDialog(R.string.apps_safety_keep).performClick()
        rule.mainClock.advanceTimeByFrame()
        rule.mainClock.autoAdvance = true
        assertEquals(0, dialogs())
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
    private fun everythingIsReachable(readable: Int = READABLE_DP) {
        show(AppVerdict.HIGH)
        for (step in steps) {
            tap(step.label)
            for (id in listOf(R.string.apps_safety_first_other) + common) {
                inDialog(id).performScrollTo().assertIsDisplayed()
            }
            val height = readableHeight()
            assertTrue("${string(step.confirm)}: only $height dp of text", height >= readable)
            for (id in listOf(R.string.apps_safety_keep, R.string.action_leave_now, step.confirm)) {
                assertWhole(inDialog(id))
            }
            inDialog(R.string.apps_safety_keep).performClick()
            assertEquals(0, launched.size)
            tap(step.label)
            goOn(step.confirm)
            assertEquals(step.action, launched.single().action)
            launched.clear()
        }
        state = stateOf(AppVerdict.LOW)
        tap(R.string.apps_safety_link)
        assertWhole(inDialog(R.string.contacts_see).performScrollTo())
        assertWhole(inDialog(R.string.action_dismiss))
        inDialog(R.string.action_dismiss).performClick()
        assertEquals(0, dialogs())
    }

    /** The height, in dp, of the text that is seen between the title and the buttons. */
    private fun readableHeight(): Float {
        val text = rule.onNode(hasScrollAction() and hasAnyAncestor(isDialog())).fetchSemanticsNode()
        val screen = RuntimeEnvironment.getApplication().resources.displayMetrics
        return text.boundsInRoot.height / screen.density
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

    /** A phone of 320 dp lying down, less what the system bars take. */
    @Test
    @Config(qualifiers = "es-w480dp-h272dp-land", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun with_the_largest_font_everything_is_reachable_lying_down_between_bars() = everythingIsReachable(TWO_LINES_DP)

    @Test
    @Config(qualifiers = "en-w480dp-h320dp-land", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun with_the_largest_font_everything_is_reachable_lying_down_in_english() = everythingIsReachable()
}
