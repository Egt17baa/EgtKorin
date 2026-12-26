// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ActivityInfo
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performMouseInput
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.rightClick
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.SelectionToolbar
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import java.time.Duration

/**
 * [LaunchCover] with another app opened from the toolbar of the text selected in the field (`PROCESS_TEXT`), on the
 * three screens: Compose starts it by itself, and no answer comes back. What the recents image then holds is measured
 * on the emulators (`recents_thumbnail case=process_text_app_over_share`).
 */
class SelectionCoverTest : CoveredScreens() {
    private val reader = ComponentName("other.app", "other.app.Reader")

    private fun installReader() {
        val filter = IntentFilter(Intent.ACTION_PROCESS_TEXT)
        filter.addCategory(Intent.CATEGORY_DEFAULT)
        filter.addDataType("text/plain")
        shadowOf(context.packageManager).addOrUpdateActivity(
            ActivityInfo().apply {
                packageName = reader.packageName
                name = reader.className
                nonLocalizedLabel = READER
                exported = true
            },
        )
        shadowOf(context.packageManager).addIntentFilterForActivity(reader, filter)
    }

    /** [entry] with [TEXT] in its field, all of it selected, and the toolbar Android shows for the selection. */
    private fun <A : ComponentActivity> withASelection(
        entry: Class<A>,
        intent: Intent,
    ): Pair<ActivityController<A>, SelectionToolbar> {
        installReader()
        val controller = opened(entry, intent)
        controller.windowFocusChanged(true)
        val field = compose.onNode(hasSetTextAction())
        field.performTextReplacement(TEXT)
        val toolbar = SelectionToolbar(controller.get().window)
        // Only the action an accessibility service has for it, as on the emulators.
        field.performSemanticsAction(SemanticsActions.SetSelection) { assertTrue(it(0, TEXT.length, false)) }
        compose.waitForIdle()
        assertTrue("${entry.simpleName}: ${toolbar.offered()}", READER in toolbar.offered())
        assertFalse("${entry.simpleName}: selected", secure(controller.get()))
        return controller to toolbar
    }

    /** Taps the entry of the other app in the selection's toolbar, which starts it over this screen. */
    private fun SelectionToolbar.openTheOtherApp() {
        tapTheOtherApp()
        twoFrames()
    }

    /** The tap alone, with no frame of this screen after it. */
    private fun SelectionToolbar.tapTheOtherApp() {
        assertTrue(choose(READER))
        compose.waitForIdle()
    }

    /** On top of [entry], opened from its selection. */
    private fun <A : ComponentActivity> readerOver(
        entry: Class<A>,
        intent: Intent,
    ): ActivityController<A> {
        val (controller, toolbar) = withASelection(entry, intent)
        toolbar.openTheOtherApp()
        val started = shadowOf(controller.get()).nextStartedActivity
        assertEquals(entry.simpleName, reader, started?.component)
        assertEquals(entry.simpleName, TEXT, started?.getStringExtra(Intent.EXTRA_PROCESS_TEXT))
        assertTrue("${entry.simpleName}: tapped", secure(controller.get()))
        controller.underTheDialog()
        assertTrue("${entry.simpleName}: under the other app", secure(controller.get()))
        return controller
    }

    @Test
    fun an_app_opened_for_the_selected_text_is_covered_until_this_screen_is_in_front() {
        for ((entry, intent) in entries) {
            val controller = readerOver(entry, intent)
            controller.resume()
            compose.waitForIdle()
            assertTrue("${entry.simpleName}: resumed under it", secure(controller.get()))
            controller.windowFocusChanged(true)
            compose.waitForIdle()
            assertFalse("${entry.simpleName}: in front again", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    /**
     * A rotation or the end of this process under the other app: covered until this screen is in front, and not after
     * it. The share is left out of the second, as with the picker.
     */
    @Test
    fun recreated_under_the_other_app_keeps_the_flag_until_this_screen_is_in_front() {
        for (rotation in listOf(true, false)) {
            for ((entry, intent) in entries.filter { rotation || it.first != ShareActivity::class.java }) {
                val case = "${entry.simpleName} rotation=$rotation"
                val next = readerOver(entry, intent).recreated(intent, dialogOnTop = true, rotation = rotation)
                assertTrue("$case: recreated under the other app", secure(next.get()))
                val again = next.recreated(intent, dialogOnTop = true, rotation = rotation)
                assertTrue("$case: and once more", secure(again.get()))
                again.inFrontAgain()
                assertFalse("$case: in front again", secure(again.get()))
                val after = again.recreated(intent, dialogOnTop = false, rotation = rotation)
                assertFalse("$case: recreated later", secure(after.get()))
                after.pause().stop().destroy()
            }
        }
    }

    /** In a split screen the other app may open on the other side: this one is never paused, only loses the focus. */
    @Test
    fun an_app_opened_beside_this_screen_is_covered_until_the_focus_is_back() {
        for ((entry, intent) in entries) {
            val (controller, toolbar) = withASelection(entry, intent)
            toolbar.openTheOtherApp()
            controller.windowFocusChanged(false)
            compose.waitForIdle()
            assertTrue("${entry.simpleName}: the other side has the focus", secure(controller.get()))
            controller.windowFocusChanged(true)
            compose.waitForIdle()
            assertFalse("${entry.simpleName}: the focus is back", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    /** Uninstalled with the toolbar open: nothing opens, this screen goes on as it was and the buttons work. */
    @Test
    fun an_app_that_is_gone_leaves_the_screen_as_it_was() {
        for ((entry, intent) in entries) {
            val (controller, toolbar) = withASelection(entry, intent)
            shadowOf(context.packageManager).removeActivity(reader)
            val app = shadowOf(context.applicationContext as Application)
            app.checkActivities(true)
            app.clearNextStartedActivities()
            toolbar.openTheOtherApp()
            assertNull(entry.simpleName, shadowOf(controller.get()).nextStartedActivity)
            assertFalse("${entry.simpleName}: not started", secure(controller.get()))
            compose.onNode(hasSetTextAction()).assertTextContains(TEXT)
            app.checkActivities(false)
            tap(R.string.check_pick_image)
            assertNotNull("${entry.simpleName}: a button", shadowOf(controller.get()).nextStartedActivityForResult)
            controller.pause().stop().destroy()
        }
    }

    /** Covered at once and started only with the second frame, once; a second tap meanwhile starts nothing more. */
    @Test
    fun the_other_app_is_started_with_the_second_frame_and_once() {
        for ((entry, intent) in entries) {
            val (controller, toolbar) = withASelection(entry, intent)
            val activity = shadowOf(controller.get())
            toolbar.tapTheOtherApp()
            assertTrue("${entry.simpleName}: tapped", secure(controller.get()))
            assertNull("${entry.simpleName}: no frame yet", activity.nextStartedActivity)
            frame()
            assertNull("${entry.simpleName}: one frame", activity.nextStartedActivity)
            tapWithNoFrame(R.string.check_pick_image)
            frame()
            assertEquals("${entry.simpleName}: two frames", reader, activity.nextStartedActivity?.component)
            twoFrames()
            assertNull("${entry.simpleName}: once", activity.nextStartedActivity)
            assertTrue("${entry.simpleName}: started", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun a_pause_or_the_limit_before_the_second_frame_starts_no_app() {
        for ((entry, intent) in entries) {
            for (paused in listOf(true, false)) {
                val case = "${entry.simpleName} paused=$paused"
                val (controller, toolbar) = withASelection(entry, intent)
                toolbar.tapTheOtherApp()
                frame()
                if (paused) controller.underTheDialog() else shadowOf(Looper.getMainLooper()).idleFor(LIMIT)
                assertFalse("$case: uncovered", secure(controller.get()))
                controller.inFrontAgain()
                twoFrames()
                assertNull("$case: started", shadowOf(controller.get()).nextStartedActivity)
                assertFalse("$case: afterwards", secure(controller.get()))
                controller.pause().stop().destroy()
            }
        }
    }

    /** The focus goes to the other side of a split screen before the app is started: its way back still ends it. */
    @Test
    fun the_focus_lost_before_the_app_is_started_ends_the_cover_when_it_is_back() {
        for ((entry, intent) in entries) {
            val (controller, toolbar) = withASelection(entry, intent)
            toolbar.tapTheOtherApp()
            controller.windowFocusChanged(false)
            compose.waitForIdle()
            assertTrue("${entry.simpleName}: waiting", secure(controller.get()))
            twoFrames()
            assertEquals(entry.simpleName, reader, shadowOf(controller.get()).nextStartedActivity?.component)
            assertTrue("${entry.simpleName}: the other side has the focus", secure(controller.get()))
            controller.windowFocusChanged(true)
            compose.waitForIdle()
            assertFalse("${entry.simpleName}: the focus is back", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    /** The focus lost and back, all of it before the app is started, is not its way back. */
    @Test
    fun the_focus_back_before_the_app_is_started_keeps_the_flag() {
        for ((entry, intent) in entries) {
            val (controller, toolbar) = withASelection(entry, intent)
            toolbar.tapTheOtherApp()
            for (focus in listOf(false, true)) {
                controller.windowFocusChanged(focus)
                compose.waitForIdle()
            }
            twoFrames()
            assertEquals(entry.simpleName, reader, shadowOf(controller.get()).nextStartedActivity?.component)
            assertTrue(entry.simpleName, secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    /**
     * Chosen from the menu of a right click, a window with the focus while it is open: the focus that this screen lost
     * before the tap comes back when the menu closes, before the app is started or after it. It is not its way back.
     */
    @Test
    fun an_app_chosen_from_the_right_click_menu_is_covered_when_the_menu_gives_the_focus_back() {
        for ((entry, intent) in entries) {
            for (backBeforeTheStart in listOf(true, false)) {
                val case = "${entry.simpleName} backBeforeTheStart=$backBeforeTheStart"
                val (controller, _) = withASelection(entry, intent)
                compose.onNode(hasSetTextAction()).performMouseInput { rightClick(Offset(INSIDE_THE_TEXT, centerY)) }
                compose.waitForIdle()
                controller.windowFocusChanged(false)
                compose.waitForIdle()
                compose.onNodeWithText(READER).performClick()
                compose.waitForIdle()
                assertTrue("$case: tapped", secure(controller.get()))
                if (!backBeforeTheStart) twoFrames()
                controller.windowFocusChanged(true)
                compose.waitForIdle()
                assertTrue("$case: the focus is back", secure(controller.get()))
                if (backBeforeTheStart) twoFrames()
                assertEquals(case, reader, shadowOf(controller.get()).nextStartedActivity?.component)
                assertTrue("$case: started", secure(controller.get()))
                controller.underTheDialog()
                assertTrue("$case: under the other app", secure(controller.get()))
                controller.inFrontAgain()
                assertFalse("$case: in front again", secure(controller.get()))
                controller.pause().stop().destroy()
            }
        }
    }

    private companion object {
        /** From the left edge of the field, in pixels: over its text. */
        const val INSIDE_THE_TEXT = 80f
        val LIMIT: Duration = Duration.ofSeconds(1)
        const val READER = "Lector"
        const val TEXT = "https://ejemplo.test/seleccionado"
    }
}
