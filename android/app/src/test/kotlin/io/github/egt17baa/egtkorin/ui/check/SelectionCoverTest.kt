// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ActivityInfo
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performMouseInput
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.rightClick
import androidx.lifecycle.ViewModelProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.SelectionToolbar
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.robolectric.Robolectric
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
        compose.onNode(hasSetTextAction()).performTextReplacement(TEXT)
        return controller to selectAll(controller.get())
    }

    /** All of [TEXT] selected in the field of [activity], and the toolbar for it; nothing is covered for that. */
    private fun selectAll(activity: ComponentActivity): SelectionToolbar {
        val toolbar = select(activity)
        assertFalse("${activity.javaClass.simpleName}: selected", secure(activity))
        return toolbar
    }

    private fun select(activity: ComponentActivity): SelectionToolbar {
        val case = activity.javaClass.simpleName
        val toolbar = SelectionToolbar(activity.window)
        // Only the action an accessibility service has for it, as on the emulators; the same one again is refused.
        val field = compose.onNode(hasSetTextAction())
        field.performSemanticsAction(SemanticsActions.SetSelection) { it(0, 0, false) }
        compose.waitForIdle()
        field.performSemanticsAction(SemanticsActions.SetSelection) { assertTrue(it(0, TEXT.length, false)) }
        compose.waitForIdle()
        assertTrue("$case: ${toolbar.offered()}", READER in toolbar.offered())
        return toolbar
    }

    /** How many times the screen shows the text [id]. */
    private fun shown(id: Int): Int = compose.onAllNodesWithText(context.getString(id)).fetchSemanticsNodes().size

    private fun afterTheLimit() {
        shadowOf(Looper.getMainLooper()).idleFor(LIMIT)
        compose.waitForIdle()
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

    /** Uninstalled with the toolbar open: nothing opens, it is said, and the text and the buttons are as they were. */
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
            assertEquals("${entry.simpleName}: said", 1, shown(R.string.check_app_not_opened))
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
            afterTheLimit()
            assertEquals("${entry.simpleName}: said", 0, shown(R.string.check_app_not_opened))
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
     * With the result of the text selected on the screen: at the limit it is said beside the result, once and read out,
     * until it is closed or something else is tapped.
     */
    @Test
    fun at_the_limit_it_is_said_beside_the_result_until_the_next_tap() {
        val closings = listOf(R.string.action_dismiss, R.string.check_pick_image, R.string.check_qr_scan, null)
        for ((entry, intent) in entries) {
            val (controller, _) = withASelection(entry, intent)
            tapWithNoFrame(R.string.check_run)
            fakes.await(ViewModelProvider(controller.get())[CheckViewModel::class.java])
            compose.waitForIdle()
            assertEquals("${entry.simpleName}: a result", 1, shown(R.string.check_level_danger_detail))
            for (closing in closings) {
                val case = "${entry.simpleName} ${closing?.let(context::getString)}"
                selectAll(controller.get()).tapTheOtherApp()
                assertEquals("$case: waiting", 0, shown(R.string.check_app_not_opened))
                afterTheLimit()
                twoFrames()
                assertNull("$case: started", shadowOf(controller.get()).nextStartedActivity)
                assertFalse("$case: uncovered", secure(controller.get()))
                assertEquals("$case: said", 1, shown(R.string.check_app_not_opened))
                compose
                    .onNodeWithText(context.getString(R.string.check_app_not_opened))
                    .assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
                assertEquals("$case: the result", 1, shown(R.string.check_level_danger_detail))
                if (closing == null) selectAll(controller.get()).tapTheOtherApp() else tapWithNoFrame(closing)
                assertEquals("$case: closed", 0, shown(R.string.check_app_not_opened))
                assertEquals("$case: the result stays", 1, shown(R.string.check_level_danger_detail))
                // What that tap was to launch is dropped, and says nothing.
                controller.underTheDialog()
                controller.inFrontAgain()
            }
            controller.pause().stop().destroy()
        }
    }

    /** Under a field so long that what comes after it is off the screen: the screen goes to the message, all of it. */
    @Test
    fun the_message_is_on_the_screen_with_a_long_text() {
        for ((entry, intent) in entries) {
            val (controller, _) = withASelection(entry, intent)
            compose.onNode(hasSetTextAction()).performTextReplacement(TEXT + "\nuna línea más".repeat(LINES))
            selectAll(controller.get()).tapTheOtherApp()
            afterTheLimit()
            val said = compose.onNodeWithText(context.getString(R.string.check_app_not_opened))
            said.assertIsDisplayed()
            val node = said.fetchSemanticsNode()
            assertEquals("${entry.simpleName}: whole", node.size.height.toFloat(), node.boundsInRoot.height, 1f)
            controller.pause().stop().destroy()
        }
    }

    /** Another screen of the app in place of the checker: its view model hears nothing of what was waiting. */
    @Test
    fun the_screen_left_meanwhile_says_nothing() {
        installReader()
        val controller = Robolectric.buildActivity(ComponentActivity::class.java).setup()
        val activity = controller.get()
        front = activity
        val checker = mutableStateOf(true)
        val vm = CheckFakes().vm().apply { setText(TEXT) }
        activity.setContent { AuroraTheme { if (checker.value) CheckRoute(vm, ZxingLiveQrScan(), {}) } }
        controller.windowFocusChanged(true)
        compose.waitForIdle()
        selectAll(activity).tapTheOtherApp()
        assertTrue("waiting", secure(activity))
        checker.value = false
        compose.waitForIdle()
        twoFrames()
        afterTheLimit()
        assertNull("started", shadowOf(activity).nextStartedActivity)
        assertFalse("left", secure(activity))
        assertEquals("said", CheckUiState(text = TEXT), vm.state.value)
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
                openTheMenu()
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

    /**
     * The menu of a right click on the selection. Compose shows it only once the text has been classified, on a thread
     * of its own that [compose] does not wait for.
     */
    private fun openTheMenu() {
        compose.onNode(hasSetTextAction()).performMouseInput { rightClick(Offset(INSIDE_THE_TEXT, centerY)) }
        compose.waitUntil(MENU_MS) { compose.onAllNodesWithText(READER).fetchSemanticsNodes().isNotEmpty() }
        compose.waitForIdle()
    }

    /**
     * The app chosen from the menu of a right click and started; the menu closed and [focusHere], or the focus went to
     * the other side of a split screen with no stop here. Nothing paused this screen, which is covered.
     */
    private fun <A : ComponentActivity> startedFromTheMenu(
        entry: Class<A>,
        intent: Intent,
        focusHere: Boolean = true,
    ): ActivityController<A> {
        val (controller, _) = withASelection(entry, intent)
        openTheMenu()
        controller.windowFocusChanged(false)
        compose.waitForIdle()
        compose.onNodeWithText(READER).performClick()
        compose.waitForIdle()
        twoFrames()
        assertEquals(entry.simpleName, reader, shadowOf(controller.get()).nextStartedActivity?.component)
        if (focusHere) controller.windowFocusChanged(true)
        compose.waitForIdle()
        return controller
    }

    /** The doors, by the tap on each: the scan with the camera granted or not, the picker and the other app. */
    private fun doors(activity: ComponentActivity): Map<String, () -> Unit> {
        val app = shadowOf(context.applicationContext as Application)
        return mapOf(
            "permission" to {
                app.denyPermissions(Manifest.permission.CAMERA)
                tapWithNoFrame(R.string.check_qr_scan)
            },
            "capture" to {
                grantCamera()
                tapWithNoFrame(R.string.check_qr_scan)
            },
            "picker" to { tapWithNoFrame(R.string.check_pick_image) },
            "other app" to {
                // Touched, not clicked: the field shows no toolbar to a mouse.
                compose.onNode(hasSetTextAction()).performTouchInput { click(Offset(INSIDE_THE_TEXT, centerY)) }
                select(activity).tapTheOtherApp()
            },
        )
    }

    /**
     * Beside this screen, the app never paused it nor took the focus from it, so nothing tells that it is over there.
     * No clock takes the flag off, but after a second a tap at any door goes on; with no frame in between, which it
     * would wait for if the flag had been off.
     */
    @Test
    fun a_tap_answers_again_with_the_flag_still_on_when_the_app_never_came_on_top() {
        for ((entry, intent) in entries) {
            for (door in listOf("permission", "capture", "picker", "other app")) {
                val controller = startedFromTheMenu(entry, intent)
                shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(30))
                compose.waitForIdle()
                assertTrue("${entry.simpleName} $door: no clock uncovers", secure(controller.get()))
                doors(controller.get()).getValue(door)()
                assertNotNull("${entry.simpleName} $door: opened", shadowOf(controller.get()).nextStartedActivity)
                assertTrue("${entry.simpleName} $door: covered", secure(controller.get()))
                controller.underTheDialog()
                assertTrue("${entry.simpleName} $door: under it", secure(controller.get()))
                controller.pause().stop().destroy()
            }
        }
    }

    /** Too soon to tell, without the focus, or under something: a tap does nothing, and the flag stays. */
    @Test
    fun a_tap_does_nothing_while_the_app_may_still_come_on_top_or_is_there() {
        for ((entry, intent) in entries) {
            for (scene in listOf("soon", "no focus", "under it")) {
                val case = "${entry.simpleName} $scene"
                val controller = startedFromTheMenu(entry, intent, focusHere = scene != "no focus")
                if (scene != "soon") shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(5))
                if (scene == "under it") {
                    // Resumed for a moment under another one, as Android does when it recreates an activity.
                    controller.underTheDialog()
                    controller.resume()
                    compose.waitForIdle()
                }
                tapWithNoFrame(R.string.check_pick_image)
                twoFrames()
                assertNull("$case: opened", shadowOf(controller.get()).nextStartedActivity)
                assertTrue("$case: covered", secure(controller.get()))
                controller.pause().stop().destroy()
            }
        }
    }

    /** The camera, its permission and the picker give an answer: until it comes, however long, no other tap goes on. */
    @Test
    fun a_tap_does_nothing_while_what_was_opened_still_owes_its_answer() {
        for ((entry, intent) in entries) {
            for (door in listOf("permission", "capture", "picker")) {
                val case = "${entry.simpleName} $door"
                val controller = opened(entry, intent)
                controller.windowFocusChanged(true)
                compose.waitForIdle()
                doors(controller.get()).getValue(door)()
                twoFrames()
                assertNotNull("$case: opened", shadowOf(controller.get()).nextStartedActivity)
                shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(5))
                tapWithNoFrame(R.string.check_pick_image)
                twoFrames()
                assertNull("$case: opened another", shadowOf(controller.get()).nextStartedActivity)
                assertTrue("$case: covered", secure(controller.get()))
                controller.pause().stop().destroy()
            }
        }
    }

    /** The explanation of a scan has the focus while it is open: its closing is not the way back of an earlier app. */
    @Test
    fun an_explanation_after_another_app_keeps_the_flag_when_it_closes() {
        for ((entry, intent) in entries) {
            for (cameBack in listOf(true, false)) {
                val case = "${entry.simpleName} cameBack=$cameBack"
                val controller = startedFromTheMenu(entry, intent)
                if (cameBack) {
                    controller.underTheDialog()
                    controller.inFrontAgain()
                    assertFalse("$case: in front again", secure(controller.get()))
                } else {
                    shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(5))
                }
                val permissions = shadowOf(context.packageManager)
                permissions.setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, true)
                tapWithNoFrame(R.string.check_qr_scan)
                twoFrames()
                for (focus in listOf(false, true)) {
                    controller.windowFocusChanged(focus)
                    compose.waitForIdle()
                }
                assertTrue("$case: the explanation closed", secure(controller.get()))
                tapWithNoFrame(R.string.check_camera_rationale_continue)
                assertNotNull("$case: asked", shadowOf(controller.get()).nextStartedActivity)
                controller.pause().stop().destroy()
            }
        }
    }

    /** [LaunchCover] alone: a focus that was back before the start leaves nothing for a later [LaunchCover.inFront]. */
    @Test
    fun a_focus_back_before_the_start_does_not_count_as_lost_after_it() {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        front = activity
        val cover = LaunchCover(activity.window, activity.lifecycle)
        var started = 0
        assertTrue(cover.begin())
        cover.launch(answers = false) { started++ }
        cover.focusLost()
        cover.inFront()
        twoFrames()
        assertEquals(1, started)
        cover.inFront()
        assertTrue("not its way back", secure(activity))
        cover.focusLost()
        cover.inFront()
        assertFalse("its way back", secure(activity))
    }

    private companion object {
        /** From the left edge of the field, in pixels: over its text. */
        const val INSIDE_THE_TEXT = 80f
        const val LINES = 40
        const val MENU_MS = 10_000L
        val LIMIT: Duration = Duration.ofSeconds(1)
        const val READER = "Lector"
        const val TEXT = "https://ejemplo.test/seleccionado"
    }
}
