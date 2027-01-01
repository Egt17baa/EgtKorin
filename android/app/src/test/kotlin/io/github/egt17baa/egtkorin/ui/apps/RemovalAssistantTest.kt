// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.ComponentName
import android.content.Intent
import android.provider.Settings
import android.view.View
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.Dispatchers
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

/** The assistant that helps to remove an app, over a phone of ours; `launch` is a recording fake. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h3000dp")
class RemovalAssistantTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val phone = FakeRemovalPhone()
    private val vm by lazy { RemovalViewModel(phone.sources(), Dispatchers.Unconfined) }
    private val launched = mutableListOf<Intent>()
    private var contacts = 0
    private var reports = 0
    private var backs = 0
    private var shown by mutableStateOf(true)
    private val owner =
        object : LifecycleOwner {
            val registry = LifecycleRegistry.createUnsafe(this).apply { currentState = Lifecycle.State.RESUMED }
            override val lifecycle: Lifecycle get() = registry
        }

    private fun string(
        id: Int,
        vararg args: Any,
    ): String = rule.activity.getString(id, *args)

    private fun show() {
        val actions = RemovalActions({ backs++ }, { contacts++ }, launch = { launched += it }, onReport = { reports++ })
        rule.runOnUiThread {
            rule.activity.setContent {
                CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                    AuroraTheme { if (shown) RemovalRoute(vm, WATCHER, actions) }
                }
            }
        }
        rule.waitForIdle()
    }

    @After
    fun close() = vm.close()

    private fun away() = rule.runOnIdle { owner.registry.currentState = Lifecycle.State.CREATED }

    private fun comeBack() {
        rule.runOnIdle { owner.registry.currentState = Lifecycle.State.RESUMED }
        rule.waitForIdle()
    }

    private fun onScreen(text: String) = rule.onNode(hasText(text) and !hasAnyAncestor(isDialog()))

    private fun count(text: String): Int {
        val nodes = rule.onAllNodes(hasText(text) and !hasAnyAncestor(isDialog()))
        return nodes.fetchSemanticsNodes().size
    }

    private fun inDialog(id: Int) = rule.onNode(hasText(string(id)) and hasAnyAncestor(isDialog()))

    private fun dialogs() = rule.onAllNodes(isDialog()).fetchSemanticsNodes().size

    private fun tap(id: Int) = rule.onNode(hasText(string(id)) and hasClickAction()).performClick()

    private fun goOn(id: Int) {
        rule.mainClock.advanceTimeBy(700)
        inDialog(id).performClick()
        rule.waitForIdle()
    }

    /** With the other ways out and in the warning before uninstalling, until the app is gone. */
    @Test
    fun a_report_can_be_saved_before_the_app_is_removed() {
        phone.capabilities = NOBODY
        show()
        tap(R.string.report_save)
        assertEquals(1, reports)
        tap(R.string.apps_action_uninstall)
        inDialog(R.string.report_save).performClick()
        assertEquals(2, reports)
        assertEquals(0, dialogs())
        assertEquals(0, launched.size)
        away()
        phone.takeAway(RemovalStep.UNINSTALL)
        comeBack()
        assertEquals("nothing to read any more", 0, count(string(R.string.report_save)))
        assertEquals(1, count(string(R.string.contacts_see)))
    }

    /** Goes through [step] with its button, and its warning if there is one, does it or not, and comes back. */
    private fun take(
        step: Way,
        does: Boolean = true,
    ) {
        tap(step.button)
        if (dialogs() > 0) goOn(step.confirm)
        away()
        if (does) phone.takeAway(step.step)
        comeBack()
    }

    private class Way(
        val step: RemovalStep,
        val button: Int,
        val action: String,
        val confirm: Int = R.string.apps_settings_safety_confirm,
    )

    private val ways =
        listOf(
            Way(RemovalStep.ADMIN, R.string.apps_action_admin_settings, Settings.ACTION_SECURITY_SETTINGS),
            Way(
                RemovalStep.ACCESSIBILITY,
                R.string.apps_action_accessibility_settings,
                Settings.ACTION_ACCESSIBILITY_SETTINGS,
            ),
            Way(
                RemovalStep.NOTIFICATIONS,
                R.string.removal_open_notifications,
                Settings.ACTION_NOTIFICATION_LISTENER_DETAIL_SETTINGS,
            ),
            Way(RemovalStep.KEYBOARD, R.string.removal_open_keyboard, Settings.ACTION_INPUT_METHOD_SETTINGS),
            Way(RemovalStep.AUTOFILL, R.string.removal_open_autofill, Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE),
            Way(
                RemovalStep.UNINSTALL,
                R.string.apps_action_uninstall,
                Intent.ACTION_DELETE,
                R.string.apps_uninstall_safety_confirm,
            ),
        )

    @Test
    fun the_warning_comes_before_the_first_step_and_again_before_uninstalling() {
        val listener = ComponentName(WATCHER, "$WATCHER.Listener")
        phone.entries = RemovalEntries(listener = listener)
        show()
        assertEquals(RemovalStep.entries, ways.map { it.step })
        for (way in ways) {
            tap(way.button)
            val warns = way.step in setOf(RemovalStep.ADMIN, RemovalStep.UNINSTALL)
            assertEquals("${way.step}", if (warns) 1 else 0, dialogs())
            if (warns) {
                assertEquals("${way.step}: nothing before the choice", 0, launched.size)
                goOn(way.confirm)
            }
            assertEquals(way.action, launched.single().action)
            launched.clear()
            away()
            phone.takeAway(way.step)
            comeBack()
        }
        onScreen(string(R.string.apps_safety_other_ways)).assertExists()
        for (way in ways) {
            val button = rule.onNode(hasText(string(way.button)) and hasClickAction())
            button.assertDoesNotExist()
        }
    }

    /** The first step may be any of them. */
    @Test
    fun whatever_the_first_step_is_it_warns() {
        for (way in ways) {
            phone.capabilities = FakeRemovalPhone.everything()
            phone.facts = FakeRemovalPhone().facts
            ways.takeWhile { it.step != way.step }.forEach { phone.takeAway(it.step) }
            vm.forget()
            shown = false
            if (way.step == RemovalStep.ADMIN) show()
            rule.waitForIdle()
            shown = true
            rule.waitForIdle()
            tap(way.button)
            assertEquals("${way.step}", 1, dialogs())
            inDialog(R.string.contacts_see).assertExists()
            inDialog(R.string.apps_safety_keep).performClick()
        }
        assertEquals(0, launched.size)
    }

    /** Closing the warning is not having gone on: the next step still warns. */
    @Test
    fun a_warning_that_was_closed_comes_again() {
        show()
        repeat(2) {
            tap(R.string.apps_action_admin_settings)
            assertEquals(1, dialogs())
            inDialog(R.string.apps_safety_keep).performClick()
        }
        phone.takeAway(RemovalStep.ADMIN)
        away()
        comeBack()
        tap(R.string.apps_action_accessibility_settings)
        assertEquals("done elsewhere", 1, dialogs())
        assertEquals(0, launched.size)
    }

    /** Once more after leaving the assistant. */
    @Test
    fun leaving_and_coming_back_warns_again() {
        show()
        take(ways[0])
        launched.clear()
        shown = false
        rule.waitForIdle()
        assertEquals("nothing is kept", RemovalState(), vm.state.value)
        shown = true
        rule.waitForIdle()
        tap(R.string.apps_action_accessibility_settings)
        assertEquals(1, dialogs())
        assertEquals(0, launched.size)
    }

    @Test
    fun each_step_shows_the_exact_name_to_look_for() {
        phone.entries =
            RemovalEntries(
                mapOf(
                    RemovalStep.ADMIN to listOf("Updates"),
                    RemovalStep.ACCESSIBILITY to listOf("System service", "Wi-Fi"),
                    RemovalStep.KEYBOARD to listOf("Keys"),
                ),
            )
        show()
        val off = { name: String -> string(R.string.removal_turn_off, name) }
        val other = { name: String -> string(R.string.removal_choose_other, name) }
        val said =
            mapOf(
                RemovalStep.ADMIN to listOf(off("Updates")),
                RemovalStep.ACCESSIBILITY to listOf(off("System service"), off("Wi-Fi")),
                RemovalStep.NOTIFICATIONS to listOf(off("Example watcher")),
                RemovalStep.KEYBOARD to listOf(other("Keys")),
                RemovalStep.AUTOFILL to listOf(other("Example watcher")),
                RemovalStep.UNINSTALL to listOf(string(R.string.apps_uninstall_note)),
            )
        for (way in ways) {
            val texts = said.getValue(way.step)
            for (text in texts) onScreen(text).assertIsDisplayed()
            take(way)
            for (text in texts) assertEquals("${way.step} is done", 0, count(text))
        }
    }

    /** An app chooses its names: one line, and cut. */
    @Test
    fun a_name_cannot_pass_for_a_text_of_ours() {
        phone.entries = RemovalEntries(mapOf(RemovalStep.ADMIN to listOf("Safe\n\u202Eapp" + "x".repeat(500))))
        show()
        val line =
            rule
                .onNode(hasText("Busca «", substring = true))
                .fetchSemanticsNode()
                .config[SemanticsProperties.Text]
                .joinToString("")
        assertTrue(line, '\n' !in line && '\u202E' !in line && line.length < 150)
    }

    @Test
    fun coming_back_reads_again() {
        show()
        val before = phone.reads
        val active = string(R.string.removal_still_active)
        val done = string(R.string.removal_done)
        assertEquals("before going there it is why the step is here", 0, count(active))
        take(ways[0], does = false)
        assertTrue("read on coming back", phone.reads > before)
        assertEquals(1, count(active))
        val live = onScreen(active).fetchSemanticsNode().config.getOrNull(SemanticsProperties.LiveRegion)
        assertEquals("a screen reader says it by itself", LiveRegionMode.Polite, live)
        assertEquals(0, count(done))
        take(ways[0])
        assertEquals(1, count(done))
        assertEquals(0, count(active))
        phone.failing += FakeRemovalPhone.Part.CAPABILITIES
        away()
        comeBack()
        assertEquals("not read is not done", 0, count(done))
        assertTrue(count(string(R.string.removal_unknown)) > 0)
    }

    /** Neither the first step, that warned, nor a later one, that did not, stops the way when it is not done. */
    @Test
    fun a_step_that_is_not_done_does_not_stop_the_way() {
        show()
        for (way in ways.dropLast(1)) take(way, does = false)
        val uninstall = hasText(string(R.string.apps_action_uninstall)) and hasClickAction()
        rule.onNode(uninstall).assertIsDisplayed()
        assertEquals(ways.size - 1, count(string(R.string.removal_still_active)))
    }

    @Test
    fun turning_the_phone_keeps_the_open_warning_and_the_steps_taken() {
        show()
        tap(R.string.apps_action_admin_settings)
        turn()
        assertEquals("the warning", 1, dialogs())
        assertEquals(0, launched.size)
        goOn(R.string.apps_settings_safety_confirm)
        away()
        comeBack()
        turn()
        assertEquals("nothing opens by itself", 1, launched.size)
        assertEquals(1, count(string(R.string.removal_still_active)))
        tap(R.string.apps_action_accessibility_settings)
        assertEquals("already warned", 0, dialogs())
        assertEquals(Settings.ACTION_ACCESSIBILITY_SETTINGS, launched.last().action)
    }

    /** Android makes the activity again, and the view model stays. */
    private fun turn() {
        rule.activityRule.scenario.recreate()
        show()
    }

    /** Until the app is read, what its steps are is not known, nor what the warning has to say. */
    @Test
    fun no_step_can_be_taken_before_the_app_is_read() {
        val card = RemovalCard(RemovalStep.ADMIN, StepResult.STILL_ACTIVE, listOf("Example"))
        val read = RemovalState(packageName = WATCHER, label = "Example", read = true, cards = listOf(card))
        var now by mutableStateOf(read.unread())
        rule.runOnUiThread { rule.activity.setContent { AuroraTheme { RemovalAssistantScreen(now, WATCHER) } } }
        val button = rule.onNode(hasText(string(R.string.apps_action_admin_settings)) and hasClickAction())
        onScreen(string(R.string.removal_step_admin)).assertIsDisplayed()
        button.assertDoesNotExist()
        now = read
        button.assertIsDisplayed()
    }

    /** While it is read again it is not known whether a step is done: its warning waits. */
    @Test
    fun a_warning_stays_open_while_the_app_is_read_again() {
        val cards =
            listOf(
                RemovalCard(RemovalStep.ADMIN, StepResult.DONE, listOf("Example")),
                RemovalCard(RemovalStep.ACCESSIBILITY, StepResult.STILL_ACTIVE, listOf("Example")),
            )
        val first = listOf(R.string.apps_safety_first_other)
        val read = RemovalState(WATCHER, "Example", first, read = true, cards = cards)
        var now by mutableStateOf(read)
        rule.runOnUiThread { rule.activity.setContent { AuroraTheme { RemovalAssistantScreen(now, WATCHER) } } }
        tap(R.string.apps_action_accessibility_settings)
        for (next in listOf(read.unread(), read)) {
            now = next
            rule.waitForIdle()
            assertEquals("read: ${next.read}", 1, dialogs())
        }
    }

    @Test
    fun what_was_read_is_forgotten_when_the_screen_is_hidden() {
        show()
        assertTrue(vm.state.value.read)
        away()
        rule.waitForIdle()
        assertFalse(vm.state.value.read)
        val results = vm.state.value.run { cards.map { it.result } }
        assertEquals(listOf<StepResult?>(null), results.distinct())
    }

    @Test
    fun an_app_that_turns_out_to_manage_the_phone_takes_its_warning_with_it() {
        show()
        tap(R.string.apps_action_admin_settings)
        assertEquals(1, dialogs())
        for (manages in listOf(true, false)) {
            phone.manages = manages
            away()
            comeBack()
            assertEquals("manages: $manages", 0, dialogs())
        }
        assertEquals(0, launched.size)
    }

    @Test
    fun nothing_is_launched_without_a_tap() {
        show()
        repeat(3) {
            away()
            comeBack()
        }
        tap(R.string.apps_action_admin_settings)
        rule.mainClock.advanceTimeBy(5_000)
        away()
        comeBack()
        assertEquals("with the warning open", 1, dialogs())
        assertEquals(0, launched.size)
        assertEquals(emptySet<RemovalStep>(), vm.state.value.opened)
    }

    @Test
    fun an_app_that_cannot_be_removed_stops_and_says_so() {
        phone.manages = true
        show()
        for (text in listOf(R.string.removal_stays, R.string.removal_reset, R.string.contacts_see)) {
            onScreen(string(text)).assertIsDisplayed()
        }
        for (way in ways) assertEquals("${way.step}", 0, count(string(way.button)))
        assertEquals("no step, nothing to find out", 0, count(string(R.string.removal_first_step)))
    }

    /** Android said no, or the person did: the step is still there, and so is help. */
    @Test
    fun an_app_that_stays_after_the_uninstall_says_so() {
        val cards = listOf(RemovalCard(RemovalStep.UNINSTALL, StepResult.STILL_ACTIVE, listOf("Example")))
        val state =
            RemovalState(
                packageName = WATCHER,
                label = "Example",
                read = true,
                cards = cards,
                opened = setOf(RemovalStep.UNINSTALL),
                stays = true,
            )
        var now by mutableStateOf(state)
        rule.runOnUiThread { rule.activity.setContent { AuroraTheme { RemovalAssistantScreen(now, WATCHER) } } }
        onScreen(string(R.string.removal_stays)).assertIsDisplayed()
        onScreen(string(R.string.removal_reset)).assertIsDisplayed()
        rule.onNode(hasText(string(R.string.apps_action_uninstall)) and hasClickAction()).assertIsDisplayed()
        now = state.unread()
        rule.waitForIdle()
        assertEquals("being read again", 0, count(string(R.string.removal_stays)))
    }

    @Test
    fun keep_for_now_closes_and_stores_nothing() {
        show()
        ShadowLog.clear()
        tap(R.string.apps_safety_keep)
        assertEquals(1, backs)
        assertEquals(0, launched.size)
        shown = false
        rule.waitForIdle()
        assertEquals(RemovalState(), vm.state.value)
        assertEquals(emptyList<ShadowLog.LogItem>(), ShadowLog.getLogsForTag("EgtKorin"))
    }

    @Test
    fun nothing_is_logged_even_when_every_read_fails() {
        phone.failing += FakeRemovalPhone.Part.entries
        ShadowLog.clear()
        show()
        assertTrue(count(string(R.string.removal_unknown)) > 0)
        val all = ShadowLog.getLogs().filter { WATCHER in "${it.msg}${it.throwable}" || "Removal" in "${it.msg}" }
        assertEquals(emptyList<ShadowLog.LogItem>(), all)
    }

    @Test
    fun app_that_is_gone_or_changes_drops_the_step() {
        show()
        tap(R.string.apps_action_admin_settings)
        assertEquals(1, dialogs())
        val facts = checkNotNull(phone.facts)
        phone.facts = facts.copy(summary = facts.summary.copy(versionCode = 77))
        away()
        comeBack()
        assertEquals("another version", 0, dialogs())
        tap(R.string.apps_action_admin_settings)
        phone.takeAway(RemovalStep.UNINSTALL)
        away()
        comeBack()
        assertEquals("gone", 0, dialogs())
        assertEquals(0, count(string(R.string.apps_action_admin_settings)))
        onScreen(string(R.string.apps_safety_other_ways)).assertIsDisplayed()
        phone.facts = facts
        away()
        comeBack()
        assertEquals("installed again, the warning does not come back", 0, dialogs())
        assertEquals(0, launched.size)
    }

    /** A step that was done elsewhere, with its warning open, is not to be gone on with. */
    @Test
    fun a_step_that_is_done_takes_its_warning_with_it() {
        show()
        tap(R.string.apps_action_admin_settings)
        phone.takeAway(RemovalStep.ADMIN)
        away()
        comeBack()
        assertEquals(0, dialogs())
    }

    @Test
    fun who_to_call_is_one_tap_away_and_launches_nothing() {
        show()
        tap(R.string.contacts_see)
        assertEquals(1, contacts)
        tap(R.string.apps_action_admin_settings)
        inDialog(R.string.contacts_see).performScrollTo().performClick()
        assertEquals(2, contacts)
        assertEquals("the warning is closed", 0, dialogs())
        assertEquals(0, launched.size)
        assertEquals("not gone on", emptySet<RemovalStep>(), vm.state.value.opened)
    }

    /** The warning covers the button of the screen, so it has its own. */
    @Test
    fun the_app_can_be_left_from_the_screen_and_from_its_warning() {
        show()
        rule.onNode(hasText(string(R.string.action_leave_now)) and !hasAnyAncestor(isDialog())).assertIsDisplayed()
        tap(R.string.apps_action_admin_settings)
        inDialog(R.string.action_leave_now).assertIsDisplayed().performClick()
        rule.runOnUiThread { assertTrue(rule.activity.isFinishing) }
        assertEquals(0, launched.size)
    }

    @Test
    fun the_screen_and_its_warning_are_kept_for_accessibility_tools() {
        show()
        tap(R.string.apps_action_admin_settings)
        val views =
            listOf(onScreen(string(R.string.removal_title)), inDialog(R.string.apps_safety_keep)).map {
                (it.fetchSemanticsNode().root as ViewRootForTest).view
            }
        assertEquals(2, views.distinct().size)
        for (view: View in views) assertTrue(view.isAccessibilityDataSensitive)
    }

    @Test
    @Config(qualifiers = "es-w320dp-h480dp", fontScale = 2f)
    fun with_the_largest_font_the_button_of_the_step_is_reachable() {
        show()
        val label = string(R.string.apps_action_admin_settings)
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(label))
        rule
            .onNode(hasText(label) and hasClickAction())
            .performScrollTo()
            .assertIsDisplayed()
            .performClick()
        assertEquals(1, dialogs())
    }
}
