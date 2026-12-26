// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.os.Looper
import android.os.SystemClock
import android.provider.MediaStore
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.onNodeWithText
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.scan.zxing.ScanCaptureActivity
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.robolectric.Robolectric
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import java.time.Duration

/**
 * The wait of [LaunchCover]: `FLAG_SECURE` is put at the tap, and what the tap launches goes out only when two frames
 * were committed with it, because Android has it from then on. For the camera's request, the capture and the photo
 * picker, on the three screens; the app for the selected text has the same rows in `SelectionCoverTest`.
 */
class LaunchWaitTest : CoveredScreens() {
    /** A button, and what it launches with the camera [granted] or not, by its intent's action or its class. */
    private enum class Door(
        val button: Int,
        val granted: Boolean,
        val launched: String,
    ) {
        PERMISSION(R.string.check_qr_scan, false, "android.content.pm.action.REQUEST_PERMISSIONS"),
        CAPTURE(R.string.check_qr_scan, true, ScanCaptureActivity::class.java.name),
        PICKER(R.string.check_pick_image, true, MediaStore.ACTION_PICK_IMAGES),
    }

    /** The clock just before the last tap of [eachTapped]. */
    private var tappedAt = 0L

    /** What [activity] launched since the last call, by its intent's action or its class. */
    private fun launchedBy(activity: ComponentActivity): List<String?> =
        generateSequence { shadowOf(activity).nextStartedActivityForResult }
            .map { it.intent.action ?: it.intent.component?.className }
            .toList()

    private fun afterMs(ms: Long) {
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(ms))
        compose.waitForIdle()
    }

    /** Each door on each screen, tapped and with no frame since. */
    private fun eachTapped(then: (String, Door, ActivityController<out ComponentActivity>, Intent) -> Unit) {
        for (door in Door.entries) {
            val app = shadowOf(context.applicationContext as Application)
            if (door.granted) grantCamera() else app.denyPermissions(Manifest.permission.CAMERA)
            for ((entry, intent) in entries) {
                val case = "${entry.simpleName} $door"
                val controller = opened(entry, intent)
                twoFrames()
                tappedAt = SystemClock.uptimeMillis()
                tapWithNoFrame(door.button)
                assertTrue("$case: tapped", secure(controller.get()))
                assertEquals("$case: no frame yet", NOTHING, launchedBy(controller.get()))
                then(case, door, controller, intent)
            }
        }
    }

    @Test
    fun nothing_goes_out_before_the_second_frame_and_then_it_does_once() =
        eachTapped { case, door, controller, _ ->
            val activity = controller.get()
            val decor = shadowOf(activity.window.decorView)
            assertTrue("$case: a frame asked for", decor.wasInvalidated())
            decor.clearWasInvalidated()
            frame()
            assertEquals("$case: one frame", NOTHING, launchedBy(activity))
            assertTrue("$case: and another asked for", decor.wasInvalidated())
            frame()
            assertEquals("$case: two frames", listOf(door.launched), launchedBy(activity))
            twoFrames()
            afterMs(LIMIT_MS)
            assertEquals("$case: once", NOTHING, launchedBy(activity))
            assertTrue("$case: the limit ends no launch that went out", secure(activity))
            controller.pause().stop().destroy()
        }

    @Test
    fun a_second_tap_meanwhile_does_nothing() =
        eachTapped { case, door, controller, _ ->
            Door.entries.forEach { tapWithNoFrame(it.button) }
            frame()
            Door.entries.forEach { tapWithNoFrame(it.button) }
            twoFrames()
            assertEquals(case, listOf(door.launched), launchedBy(controller.get()))
            controller.pause().stop().destroy()
        }

    @Test
    fun a_pause_meanwhile_launches_nothing_and_uncovers() =
        eachTapped { case, door, controller, _ ->
            frame()
            controller.underTheDialog()
            frame()
            assertEquals("$case: paused", NOTHING, launchedBy(controller.get()))
            assertFalse("$case: paused", secure(controller.get()))
            controller.inFrontAgain()
            twoFrames()
            assertEquals("$case: in front again", NOTHING, launchedBy(controller.get()))
            assertFalse("$case: in front again", secure(controller.get()))
            tap(door.button)
            assertEquals("$case: the button works", listOf(door.launched), launchedBy(controller.get()))
            controller.pause().stop().destroy()
        }

    /** Past the limit it is never launched uncovered: the scan says that the camera could not be opened. */
    @Test
    fun with_no_second_frame_in_time_nothing_is_launched() =
        eachTapped { case, door, controller, _ ->
            frame()
            // From before the tap, so the wait has at least a millisecond left: Compose moves this clock too.
            afterMs(tappedAt + LIMIT_MS - 1 - SystemClock.uptimeMillis())
            assertTrue("$case: still waiting", secure(controller.get()))
            afterMs(SLACK_MS)
            assertFalse("$case: the limit", secure(controller.get()))
            val failed = compose.onNodeWithText(context.getString(R.string.check_qr_camera_failed))
            if (door == Door.CAPTURE) failed.assertExists() else failed.assertDoesNotExist()
            twoFrames()
            assertEquals("$case: a late frame", NOTHING, launchedBy(controller.get()))
            assertFalse("$case: a late frame", secure(controller.get()))
            tap(door.button)
            assertEquals("$case: the button works", listOf(door.launched), launchedBy(controller.get()))
            controller.pause().stop().destroy()
        }

    /** A rotation, or the end of the process: the new screen has nothing on top and nothing left to launch. */
    @Test
    fun recreated_meanwhile_launches_nothing_and_has_no_flag() {
        for (rotation in listOf(true, false)) {
            eachTapped { case, _, controller, intent ->
                // A share is not a checker any more after the end of the process.
                if (rotation || controller.get() !is ShareActivity) {
                    frame()
                    val before = controller.get()
                    val next = controller.recreated(intent, dialogOnTop = false, rotation = rotation)
                    twoFrames()
                    afterMs(LIMIT_MS)
                    assertEquals("$case rotation=$rotation: old", NOTHING, launchedBy(before))
                    assertEquals("$case rotation=$rotation: new", NOTHING, launchedBy(next.get()))
                    assertFalse("$case rotation=$rotation", secure(next.get()))
                    next.pause().stop().destroy()
                } else {
                    controller.pause().stop().destroy()
                }
            }
        }
    }

    /** Another screen of the app in place of the checker: the wait goes away with it. */
    @Test
    fun the_screen_left_meanwhile_launches_nothing() {
        for (door in Door.entries) {
            if (door.granted) grantCamera()
            val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
            front = activity
            val checker = mutableStateOf(true)
            activity.setContent {
                AuroraTheme { if (checker.value) CheckRoute(CheckFakes().vm(), ZxingLiveQrScan(), {}) }
            }
            compose.waitForIdle()
            tapWithNoFrame(door.button)
            frame()
            assertTrue("$door: waiting", secure(activity))
            checker.value = false
            compose.waitForIdle()
            assertFalse("$door: left", secure(activity))
            twoFrames()
            afterMs(LIMIT_MS)
            assertEquals("$door", NOTHING, launchedBy(activity))
            assertFalse("$door: afterwards", secure(activity))
            activity.finish()
            activity.setContent {}
            compose.waitForIdle()
        }
    }

    /** The flag is in since before the request: the capture goes out with the answer, with no frame between them. */
    @Test
    fun the_capture_of_a_grant_goes_out_at_once_and_with_no_gap() {
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            tap(R.string.check_qr_scan)
            assertEquals(entry.simpleName, listOf(Door.PERMISSION.launched), launchedBy(controller.get()))
            controller.underTheDialog()
            answer(controller.get(), granted = true, askAgain = false)
            assertEquals(entry.simpleName, listOf(Door.CAPTURE.launched), launchedBy(controller.get()))
            assertTrue(entry.simpleName, secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    /** The flag is put when the explanation opens: only the frames not drawn under it yet are waited for. */
    @Test
    fun the_request_after_an_explanation_waits_only_for_the_frames_that_are_left() {
        for ((entry, intent) in entries) {
            for (drawn in 0..2) {
                val case = "${entry.simpleName} drawn=$drawn"
                val controller = opened(entry, intent)
                shadowOf(context.packageManager)
                    .setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, true)
                tapWithNoFrame(R.string.check_qr_scan)
                repeat(drawn) { frame() }
                tapWithNoFrame(R.string.check_camera_rationale_continue)
                repeat(2 - drawn) {
                    assertEquals("$case: waiting", NOTHING, launchedBy(controller.get()))
                    frame()
                }
                assertEquals(case, listOf(Door.PERMISSION.launched), launchedBy(controller.get()))
                assertTrue(case, secure(controller.get()))
                controller.pause().stop().destroy()
            }
        }
    }

    /** The answer comes to a new screen, whose window has had the flag for no frame yet: the capture waits for them. */
    @Test
    fun a_grant_that_comes_to_a_new_screen_waits_for_its_frames() {
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            tap(R.string.check_qr_scan)
            val code = shadowOf(controller.get()).lastRequestedPermission.requestCode
            assertEquals(entry.simpleName, listOf(Door.PERMISSION.launched), launchedBy(controller.get()))
            controller.underTheDialog()
            val next = controller.recreated(intent, dialogOnTop = true)
            next.inFrontOfNothingYet()
            answer(next.get(), granted = true, askAgain = false, requestCode = code)
            assertEquals("${entry.simpleName}: no frame", NOTHING, launchedBy(next.get()))
            assertTrue("${entry.simpleName}: covered", secure(next.get()))
            twoFrames()
            assertEquals(entry.simpleName, listOf(Door.CAPTURE.launched), launchedBy(next.get()))
            assertTrue("${entry.simpleName}: launched", secure(next.get()))
            next.pause().stop().destroy()
        }
    }

    /** Resumed, and the focus not here yet. */
    private fun ActivityController<*>.inFrontOfNothingYet() {
        resume()
        compose.waitForIdle()
    }

    /** Gone during the wait: caught when it is launched, and said as when it was not there at the tap. */
    @Test
    fun a_capture_gone_meanwhile_leaves_no_flag_and_is_said() {
        grantCamera()
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            tapWithNoFrame(R.string.check_qr_scan)
            frame()
            shadowOf(context.packageManager).removeActivity(ComponentName(context, ScanCaptureActivity::class.java))
            shadowOf(context.applicationContext as Application).checkActivities(true)
            frame()
            assertEquals(entry.simpleName, NOTHING, launchedBy(controller.get()))
            compose.onNodeWithText(context.getString(R.string.check_qr_camera_failed)).assertExists()
            assertFalse(entry.simpleName, secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    private companion object {
        const val LIMIT_MS = 1_000L

        /** What the clock may have moved during the tap. */
        const val SLACK_MS = 100L
        val NOTHING = emptyList<String>()
    }
}
