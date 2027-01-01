// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.os.SystemClock
import android.view.MotionEvent
import androidx.activity.ComponentActivity
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.ui.apps.AppDetailActions
import io.github.egt17baa.egtkorin.ui.apps.AppDetailScreen
import io.github.egt17baa.egtkorin.ui.apps.AppDetailState
import io.github.egt17baa.egtkorin.ui.apps.NoticeableStep
import io.github.egt17baa.egtkorin.ui.apps.RemovalActions
import io.github.egt17baa.egtkorin.ui.apps.RemovalAssistantScreen
import io.github.egt17baa.egtkorin.ui.apps.RemovalCard
import io.github.egt17baa.egtkorin.ui.apps.RemovalState
import io.github.egt17baa.egtkorin.ui.apps.RemovalStep
import io.github.egt17baa.egtkorin.ui.apps.StepResult
import io.github.egt17baa.egtkorin.ui.apps.scanRow
import io.github.egt17baa.egtkorin.ui.files.FileDetailActions
import io.github.egt17baa.egtkorin.ui.files.FileDetailScreen
import io.github.egt17baa.egtkorin.ui.files.FileDetailState
import io.github.egt17baa.egtkorin.ui.files.storedRow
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

/**
 * CRY-020 (spec Plan 5b §6, legal opinion C4): «Confío en esta app», «Restaurar», «Borrar» and «Conceder acceso a
 * todos los archivos», and the steps of an app's sheet that can be noticed, ignore a touch that Android marks as
 * passing under another window, and act only after a confirmation whose button does the same. The
 * touches are real `MotionEvent`s with the window flags set.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ObscuredTouchTest {
    /** What the safety warning of the assistant says first. */
    private val first = listOf(R.string.apps_safety_first_other)

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private fun string(
        @StringRes id: Int,
    ): String = rule.activity.getString(id)

    @Test
    fun obscured_flags_detected() {
        assertTrue(isObscured(MotionEvent.FLAG_WINDOW_IS_OBSCURED))
        assertTrue(isObscured(MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED))
        assertTrue(isObscured(MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED))
        assertFalse(isObscured(0))
        assertFalse(isObscured(MotionEvent.FLAG_CANCELED))
    }

    /** A tap (down, then up) at the centre of the node, dispatched to its Compose root with [flags]. */
    private fun SemanticsNodeInteraction.tap(flags: Int) {
        val node = fetchSemanticsNode()
        val view = (node.root as ViewRootForTest).view
        val center = node.boundsInRoot.center
        val down = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val event = event(down, action, center.x, center.y, flags)
            rule.runOnUiThread { view.dispatchTouchEvent(event) }
            event.recycle()
            rule.waitForIdle()
        }
    }

    private fun event(
        down: Long,
        action: Int,
        x: Float,
        y: Float,
        flags: Int,
    ): MotionEvent {
        val properties =
            arrayOf(
                MotionEvent.PointerProperties().apply {
                    id = 0
                    toolType = MotionEvent.TOOL_TYPE_FINGER
                },
            )
        val coords =
            arrayOf(
                MotionEvent.PointerCoords().apply {
                    this.x = x
                    this.y = y
                    pressure = 1f
                    size = 1f
                },
            )
        return MotionEvent.obtain(down, down + 10, action, 1, properties, coords, 0, 0, 1f, 1f, 0, 0, 0, flags)
    }

    private fun onScreen(text: String) = rule.onNode(hasText(text) and !hasAnyAncestor(isDialog()))

    private fun inDialog(text: String) = rule.onNode(hasText(text) and hasAnyAncestor(isDialog()))

    private fun dialogShown(text: String): Boolean =
        rule.onAllNodes(hasText(text) and hasAnyAncestor(isDialog())).fetchSemanticsNodes().isNotEmpty()

    /**
     * The whole contract for one action: obscured and partly obscured taps open nothing; a clear tap opens the
     * confirmation with [dialogText]; an obscured tap on its button does nothing; a clear one acts once.
     */
    private fun checkProtected(
        label: String,
        confirm: String,
        dialogText: String,
        acted: () -> Int,
    ) {
        for (flags in listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
            onScreen(label).performScrollTo().tap(flags)
            assertFalse("$label opened its confirmation under an overlay", dialogShown(dialogText))
        }
        assertEquals(0, acted())

        onScreen(label).performScrollTo().tap(0)
        assertTrue("$label did not ask for confirmation", dialogShown(dialogText))
        assertEquals(0, acted())

        // The safety warning's button does nothing at first; it is the overlay that is tried here.
        rule.mainClock.advanceTimeBy(700)
        for (flags in listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
            inDialog(confirm).tap(flags)
            assertEquals(0, acted())
            assertTrue(dialogShown(dialogText))
        }

        inDialog(confirm).tap(0)
        assertEquals(1, acted())
        assertFalse(dialogShown(dialogText))
    }

    @Test
    fun trust_restore_delete_grant_ignore_obscured_touches_and_confirm() {
        var trusted = 0
        var restored = 0
        var deleted = 0
        var granted = 0
        val pkg = "com.example.app"
        val state =
            AppDetailState(
                packageName = pkg,
                loaded = true,
                row = scanRow(pkg, verdict = AppVerdict.HIGH),
                enabled = true,
            )
        val restore = string(R.string.quarantine_action_restore)
        val delete = string(R.string.quarantine_action_delete)
        val deleteQuestion =
            string(R.string.quarantine_confirm_delete) + "\n\n" + string(R.string.quarantine_delete_evidence)
        val grant = string(R.string.files_action_grant_access)
        val page = mutableIntStateOf(0)
        rule.setContent {
            AuroraTheme {
                if (page.intValue == 0) {
                    AppDetailScreen(state, pkg, AppDetailActions(onTrust = { trusted++ }))
                } else {
                    Column(Modifier.verticalScroll(rememberScrollState())) {
                        ConfirmedButton(
                            label = restore,
                            title = string(R.string.quarantine_confirm_restore_title),
                            text = string(R.string.quarantine_confirm_restore_match),
                            confirmLabel = restore,
                            onConfirm = { restored++ },
                        )
                        ConfirmedButton(
                            label = delete,
                            title = string(R.string.quarantine_confirm_delete_title),
                            text = deleteQuestion,
                            confirmLabel = delete,
                            onConfirm = { deleted++ },
                        )
                        AllFilesAccessButton(onGrant = { granted++ })
                    }
                }
            }
        }
        val trust = string(R.string.apps_action_trust)
        // The card is a lazy list, and the button is under what is composed at first.
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(trust))
        checkProtected(trust, trust, string(R.string.apps_trust_confirm)) { trusted }

        page.intValue = 1
        rule.waitForIdle()
        checkProtected(restore, restore, string(R.string.quarantine_confirm_restore_match)) { restored }
        checkProtected(delete, delete, deleteQuestion) { deleted }
        // Legal opinion C3: the explainer is shown before the permission screen is opened.
        checkProtected(grant, grant, string(R.string.files_access_explainer)) { granted }
    }

    /** The sheet of an app of [verdict] with both accesses on; [launched] gets the actions it launches. */
    private fun showSheet(
        verdict: AppVerdict,
        launched: MutableList<String?>,
    ) {
        val pkg = "com.example.app"
        val state =
            AppDetailState(
                packageName = pkg,
                loaded = true,
                row = scanRow(pkg, verdict),
                enabled = true,
                capabilities = ActiveCapabilities(setOf(pkg), setOf(pkg), emptySet()),
                knownLow = verdict == AppVerdict.LOW,
            )
        val actions = AppDetailActions(launch = { launched += it.action })
        rule.setContent { AuroraTheme { AppDetailScreen(state, pkg, actions) } }
    }

    private fun scrollTo(label: String) {
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(label))
    }

    /** Every button that opens the safety warning, and the warning's own button. */
    @Test
    fun the_steps_that_can_be_noticed_ignore_obscured_touches() {
        val launched = mutableListOf<String?>()
        showSheet(AppVerdict.HIGH, launched)
        val emergency = string(R.string.apps_safety_emergency)
        for (step in NoticeableStep.entries - OF_THE_ASSISTANT) {
            val label = string(step.label)
            scrollTo(label)
            checkProtected(label, string(step.confirm), emergency) { launched.size }
            launched.clear()
        }
    }

    /** The same for every button of the assistant, the first of all to be tapped in it. */
    @Test
    fun the_steps_of_the_assistant_ignore_obscured_touches() {
        val pkg = "com.example.app"
        val launched = mutableListOf<String?>()
        var step by mutableStateOf(RemovalStep.ADMIN)
        rule.setContent {
            val cards = listOf(RemovalCard(step, StepResult.STILL_ACTIVE, listOf("Example")))
            val state =
                RemovalState(pkg, "Example", first, "$step", read = true, cards = cards)
            AuroraTheme { RemovalAssistantScreen(state, pkg, RemovalActions(launch = { launched += it.action })) }
        }
        val buttons =
            mapOf(
                RemovalStep.ADMIN to NoticeableStep.ADMIN_SETTINGS,
                RemovalStep.ACCESSIBILITY to NoticeableStep.ACCESSIBILITY_SETTINGS,
                RemovalStep.NOTIFICATIONS to NoticeableStep.NOTIFICATION_SETTINGS,
                RemovalStep.KEYBOARD to NoticeableStep.KEYBOARD_SETTINGS,
                RemovalStep.AUTOFILL to NoticeableStep.AUTOFILL_SETTINGS,
            )
        assertEquals(RemovalStep.entries - RemovalStep.UNINSTALL, buttons.keys.toList())
        for ((next, button) in buttons) {
            step = next
            rule.waitForIdle()
            val label = string(button.label)
            scrollTo(label)
            checkProtected(label, string(button.confirm), string(R.string.apps_safety_emergency)) { launched.size }
            launched.clear()
        }
    }

    /** Once warned the next step opens its screen at the first touch: that one is guarded too, and says why. */
    @Test
    fun a_step_of_the_assistant_with_no_warning_left_ignores_obscured_touches() {
        val pkg = "com.example.app"
        val launched = mutableListOf<String?>()
        var step by mutableStateOf(RemovalStep.ADMIN)
        rule.setContent {
            val cards = listOf(RemovalCard(step, StepResult.STILL_ACTIVE, listOf("Example")))
            val state = RemovalState(pkg, "Example", first, "1", read = true, cards = cards)
            AuroraTheme { RemovalAssistantScreen(state, pkg, RemovalActions(launch = { launched += it.action })) }
        }
        val first = string(R.string.apps_action_admin_settings)
        scrollTo(first)
        onScreen(first).performScrollTo().tap(0)
        rule.mainClock.advanceTimeBy(700)
        inDialog(string(R.string.apps_settings_safety_confirm)).tap(0)
        assertEquals(1, launched.size)

        step = RemovalStep.ACCESSIBILITY
        rule.waitForIdle()
        val second = string(R.string.apps_action_accessibility_settings)
        for (flags in listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
            scrollTo(second)
            onScreen(second).performScrollTo().tap(flags)
            assertEquals("opened under an overlay", 1, launched.size)
        }
        rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(string(R.string.obscured_touch_rejected)))
        onScreen(second).performScrollTo().tap(0)
        assertEquals("with no warning, at a clear touch", 2, launched.size)
    }

    private companion object {
        /** Those that only the assistant has. */
        val OF_THE_ASSISTANT =
            setOf(
                NoticeableStep.NOTIFICATION_SETTINGS,
                NoticeableStep.KEYBOARD_SETTINGS,
                NoticeableStep.AUTOFILL_SETTINGS,
            )
    }

    /** The link only opens a text, which may be needed in a hurry: an overlay does not take it away. */
    @Test
    fun the_link_to_the_safety_text_opens_under_an_overlay_and_launches_nothing() {
        val launched = mutableListOf<String?>()
        showSheet(AppVerdict.LOW, launched)
        val link = string(R.string.apps_safety_link)
        scrollTo(link)
        onScreen(link).performScrollTo().tap(MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)
        assertTrue(dialogShown(string(R.string.apps_safety_emergency)))
        inDialog(string(R.string.action_dismiss)).tap(MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)
        assertFalse(dialogShown(string(R.string.apps_safety_emergency)))
        assertEquals(0, launched.size)
    }

    /** With the text of the warning at its end, why the button did nothing is still in sight, beside the buttons. */
    @Test
    @Config(qualifiers = "es-w320dp-h480dp", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun the_note_of_a_blocked_touch_is_beside_the_buttons_of_the_warning() = noteBesideTheButtons()

    @Test
    @Config(qualifiers = "es-w480dp-h320dp-land", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun the_note_of_a_blocked_touch_is_beside_the_buttons_of_the_warning_lying_down() = noteBesideTheButtons()

    /** As above, less what the system bars take. */
    @Test
    @Config(qualifiers = "es-w480dp-h272dp-land", fontScale = 2f)
    @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun the_note_of_a_blocked_touch_never_cuts_the_buttons_of_the_warning() = noteBesideTheButtons(text = false)

    private fun noteBesideTheButtons(text: Boolean = true) {
        showSheet(AppVerdict.HIGH, mutableListOf())
        val label = string(R.string.apps_action_uninstall)
        scrollTo(label)
        onScreen(label).performScrollTo().tap(0)
        rule.mainClock.advanceTimeBy(700)
        inDialog(string(R.string.contacts_see)).performScrollTo()
        inDialog(string(R.string.apps_uninstall_safety_confirm)).tap(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        val note = string(R.string.obscured_touch_rejected)
        inDialog(note).assertIsDisplayed()
        val density = rule.activity.resources.displayMetrics.density
        val shown = inDialog(note).fetchSemanticsNode().boundsInRoot.height / density
        assertTrue("one line of it at least: $shown dp", shown >= 40)
        if (text) inDialog(string(R.string.apps_safety_calls)).assertIsDisplayed()
        for (button in listOf(R.string.apps_safety_keep, R.string.apps_uninstall_safety_confirm)) {
            val node = inDialog(string(button)).assertIsDisplayed().fetchSemanticsNode()
            assertEquals("not cut off", node.size.height.toFloat(), node.boundsInRoot.height, 1f)
        }
    }

    /**
     * CRY-022 (final review m2): the file sheet's «Mover a cuarentena» (a risk) and «Reintentar» (a known match whose
     * move failed) ignore obscured and partly obscured touches, say why, and act on a clear one. The sheet is reachable
     * from the exported launcher activity with a path, so an overlay could otherwise provoke the move.
     */
    @Test
    fun file_sheet_move_buttons_ignore_obscured_touches() {
        var moves = 0
        val risk = storedRow("/sdcard/Download/d.pdf", FileVerdict.RISK)
        val failed = storedRow("/sdcard/Download/e.apk", FileVerdict.KNOWN_MALWARE, moveFailure = MoveFailure.NO_SPACE)
        val row = mutableStateOf(risk)
        rule.setContent {
            AuroraTheme {
                FileDetailScreen(
                    FileDetailState(path = row.value.path, loaded = true, row = row.value),
                    FileDetailActions(onMove = { moves++ }),
                )
            }
        }
        val note = string(R.string.obscured_touch_rejected)
        val buttons = listOf(risk to R.string.files_alert_quarantine, failed to R.string.files_action_retry_move)
        for ((shown, label) in buttons) {
            row.value = shown
            rule.waitForIdle()
            val button = string(label)
            for (flags in listOf(MotionEvent.FLAG_WINDOW_IS_OBSCURED, MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
                rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(button))
                onScreen(button).tap(flags)
                assertEquals("$button acted under an overlay", 0, moves)
                rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(note))
                onScreen(note).assertExists()
            }
            rule.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(button))
            onScreen(button).tap(0)
            assertEquals(1, moves)
            val notes = rule.onAllNodes(hasText(note)).fetchSemanticsNodes()
            assertTrue("the note goes once a clear touch went through", notes.isEmpty())
            moves = 0
        }
    }

    // Task 21: a harmless overlay (a chat bubble) blocks the protected buttons too; the screen says why.
    @Test
    fun blocked_touch_says_why() {
        var restored = 0
        val restore = string(R.string.quarantine_action_restore)
        val note = string(R.string.obscured_touch_rejected)
        val confirmText = string(R.string.quarantine_confirm_restore)
        rule.setContent {
            AuroraTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    ConfirmedButton(restore, null, confirmText, restore) { restored++ }
                }
            }
        }
        assertTrue(rule.onAllNodes(hasText(note)).fetchSemanticsNodes().isEmpty())

        onScreen(restore).tap(MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)
        onScreen(note).assertExists()
        assertFalse(dialogShown(confirmText))

        onScreen(restore).tap(0)
        assertTrue(dialogShown(confirmText))
        val notes = rule.onAllNodes(hasText(note)).fetchSemanticsNodes()
        assertTrue("the note goes once a clear touch went through", notes.isEmpty())

        inDialog(restore).tap(MotionEvent.FLAG_WINDOW_IS_OBSCURED)
        assertTrue("said in the dialog too", dialogShown(note))
        assertEquals(0, restored)

        inDialog(restore).tap(0)
        assertEquals(1, restored)
    }
}
