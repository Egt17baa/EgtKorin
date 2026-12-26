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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollToNodeAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.ui.apps.AppDetailActions
import io.github.egt17baa.egtkorin.ui.apps.AppDetailScreen
import io.github.egt17baa.egtkorin.ui.apps.AppDetailState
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

/**
 * CRY-020 (spec Plan 5b §6, legal opinion C4): «Confío en esta app», «Restaurar», «Borrar» and «Conceder acceso a
 * todos los archivos» ignore a touch that Android marks as passing under another window, and act only after a
 * confirmation whose button does the same. The touches are real `MotionEvent`s with the window flags set.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ObscuredTouchTest {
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

        inDialog(confirm).tap(MotionEvent.FLAG_WINDOW_IS_OBSCURED)
        assertEquals(0, acted())
        assertTrue(dialogShown(dialogText))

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
                            text = string(R.string.quarantine_confirm_delete),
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
        checkProtected(trust, trust, string(R.string.apps_trusted_note)) { trusted }

        page.intValue = 1
        rule.waitForIdle()
        checkProtected(restore, restore, string(R.string.quarantine_confirm_restore_match)) { restored }
        checkProtected(delete, delete, string(R.string.quarantine_confirm_delete)) { deleted }
        // Legal opinion C3: the explainer is shown before the permission screen is opened.
        checkProtected(grant, grant, string(R.string.files_access_explainer)) { granted }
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
