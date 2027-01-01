// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogWindowProvider
import io.github.egt17baa.egtkorin.ui.check.RecentsImage
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** What Android was last told of its image for the recents, and how many times it was asked to go. */
internal class WatchedActivity : ComponentActivity() {
    var recentsImage: Boolean? = null
    var removals = 0

    override fun setRecentsScreenshotEnabled(enabled: Boolean) {
        recentsImage = enabled
        super.setRecentsScreenshotEnabled(enabled)
    }

    override fun finishAndRemoveTask() {
        removals++
        super.finishAndRemoveTask()
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class DiscreetTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private val controller = Robolectric.buildActivity(WatchedActivity::class.java)
    private val activity get() = controller.get()

    /** The views of the two screens and of the dialog, as each was composed. */
    private val views = mutableMapOf<String, View>()

    /** What is shown: two discreet screens, that may be at once, and a dialog over the first. */
    private var first by mutableStateOf(false)
    private var second by mutableStateOf(false)
    private var dialog by mutableStateOf(false)

    @After
    fun close() {
        controller.close()
    }

    /** As the app does it: `RecentsImage` over all the screens, and the discreet ones inside. */
    private fun show() {
        controller.setup()
        // With no service on, Android refuses to send an event.
        shadowOf(activity.getSystemService(AccessibilityManager::class.java)).setEnabled(true)
        rule.runOnUiThread {
            activity.setContent {
                AuroraTheme {
                    RecentsImage(checker = false)
                    Named("plain")
                    if (first) {
                        Discreet {
                            Named("first")
                            if (dialog) Dialog({ dialog = false }) { Discreet { Named("dialog") } }
                        }
                    }
                    if (second) Discreet { Named("second") }
                }
            }
        }
        rule.waitForIdle()
    }

    @Composable
    private fun Named(name: String) {
        views[name] = LocalView.current
        Text(name)
    }

    private fun change(block: () -> Unit) {
        rule.runOnUiThread(block)
        rule.waitForIdle()
    }

    private fun leaveAndComeBack() {
        change { controller.pause().stop() }
        change { controller.start().resume() }
    }

    private fun sensitive(name: String) = views.getValue(name).isAccessibilityDataSensitive

    /** Whether an event that Compose did not mark leaves the window of [name] marked. */
    private fun sendsMarked(name: String): Boolean {
        val view = views.getValue(name)
        val event = AccessibilityEvent(AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED)
        event.isAccessibilityDataSensitive = false
        var sent = false
        rule.runOnUiThread { sent = view.parent.requestSendAccessibilityEvent(view, event) }
        assertTrue("a screen reader still gets it", sent)
        return event.isAccessibilityDataSensitive
    }

    @Test
    fun recents_image_is_off_on_these_screens_and_back_on_after() {
        show()
        assertEquals(true, activity.recentsImage)
        change { first = true }
        assertEquals(false, activity.recentsImage)
        // Its last frame may still be on the screen: not yet.
        change { first = false }
        assertEquals(false, activity.recentsImage)
        leaveAndComeBack()
        assertEquals(true, activity.recentsImage)
    }

    @Test
    fun it_stays_off_with_a_dialog_or_a_system_screen_on_top() {
        show()
        change { first = true }
        change { dialog = true }
        assertEquals(false, activity.recentsImage)
        change { controller.pause().stop() }
        assertEquals("under a system screen", false, activity.recentsImage)
        change { controller.start().resume() }
        assertEquals("back from it", false, activity.recentsImage)
    }

    @Test
    fun accessibility_data_is_sensitive_on_these_screens_and_their_dialogs() {
        show()
        assertFalse(sensitive("plain"))
        assertFalse(sendsMarked("plain"))
        change { first = true }
        change { dialog = true }
        assertNotSame(views["first"], views["dialog"])
        listOf("first", "dialog").forEach {
            assertTrue(it, sensitive(it))
            assertTrue(it, sendsMarked(it))
        }
        change { first = false }
        assertFalse(sensitive("plain"))
        assertFalse(sendsMarked("plain"))
    }

    @Test
    fun the_one_that_goes_does_not_uncover_the_other() {
        show()
        change { first = true }
        change { second = true }
        change { first = false }
        assertTrue(sensitive("second"))
        assertTrue(sendsMarked("second"))
        assertEquals(false, activity.recentsImage)
        change { second = false }
        assertFalse(sensitive("plain"))
        assertFalse(sendsMarked("plain"))
    }

    /** A screen that is kept only at times is the same one throughout: nothing in it or in its dialog starts again. */
    @Test
    fun switching_it_keeps_what_is_inside() {
        var on by mutableStateOf(false)
        var made by mutableIntStateOf(0)
        controller.setup()
        shadowOf(activity.getSystemService(AccessibilityManager::class.java)).setEnabled(true)
        rule.runOnUiThread {
            activity.setContent {
                AuroraTheme {
                    RecentsImage(checker = false)
                    Discreet(on) {
                        Named("screen ${remember { ++made }}")
                        Dialog({}) { DiscreetAsBelow { Named("dialog ${remember { ++made }}") } }
                    }
                }
            }
        }
        rule.waitForIdle()
        val names = views.keys.toList()
        assertEquals("$names", 2, names.size)

        fun assertKept(kept: Boolean) {
            assertEquals("the same, not made again", names, views.keys.toList())
            for (name in names) {
                rule.onNodeWithText(name).assertExists()
                assertEquals(name, kept, sensitive(name))
                assertEquals(name, kept, sendsMarked(name))
            }
        }
        assertKept(false)
        assertEquals(true, activity.recentsImage)
        change { on = true }
        assertKept(true)
        assertEquals("with the screen already open", false, activity.recentsImage)
        change { on = false }
        assertKept(false)
        assertEquals("its last frame may still be on the screen", false, activity.recentsImage)
        leaveAndComeBack()
        assertEquals(true, activity.recentsImage)
        change { on = true }
        leaveAndComeBack()
        assertEquals("on at the start", false, activity.recentsImage)
    }

    /** A button that asks first is on many screens: its question is as discreet as each. */
    @Test
    fun a_confirmation_is_as_discreet_as_the_screen_that_asks_for_it() {
        show()
        for (discreet in listOf(true, false)) {
            rule.runOnUiThread {
                activity.setContent {
                    val button = @Composable { ConfirmedButton("Pedir", null, "Pregunta", "Hacer") {} }
                    AuroraTheme { if (discreet) Discreet { button() } else button() }
                }
            }
            rule.onNodeWithText("Pedir").performClick()
            val window = rule.onNodeWithText("Pregunta").fetchSemanticsNode().root as ViewRootForTest
            assertNotSame(activity.window.decorView, window.view.rootView)
            assertEquals(discreet, window.view.isAccessibilityDataSensitive)
            rule.onNodeWithText("Hacer").performClick()
        }
    }

    @Test
    fun screenshots_are_not_blocked() {
        show()
        change { first = true }
        change { dialog = true }
        val dialogWindow = (views.getValue("dialog").parent as DialogWindowProvider).window
        assertNotEquals(activity.window, dialogWindow)
        listOf(activity.window, dialogWindow).forEach {
            assertEquals(0, it.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    @Test
    fun leave_now_finishes_and_removes_the_task() {
        controller.setup()
        rule.runOnUiThread {
            activity.setContent { AuroraTheme { Leavable("Salir ya") { Text("dentro") } } }
        }
        rule.onNodeWithText("dentro").assertIsDisplayed()
        val leave = rule.onNodeWithText("Salir ya")
        leave.assertIsDisplayed().assertHasClickAction().assertHeightIsAtLeast(48.dp)
        assertFalse(activity.isFinishing)
        assertEquals(0, activity.removals)
        leave.performClick()
        rule.runOnIdle {
            assertTrue(activity.isFinishing)
            assertEquals(1, activity.removals)
        }
    }
}
