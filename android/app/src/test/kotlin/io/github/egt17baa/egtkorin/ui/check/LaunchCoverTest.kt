// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.app.Activity
import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.provider.MediaStore
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.core.app.ActivityOptionsCompat
import androidx.test.core.app.ApplicationProvider
import com.google.zxing.client.android.Intents
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.SelectionToolbar
import io.github.egt17baa.egtkorin.scan.LIVE_QR_FORMAT
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_CAMERA_ERROR
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_NO_CAMERA
import io.github.egt17baa.egtkorin.scan.zxing.ScanCaptureActivity
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * [LaunchCover] on the real system entries and on the app's own checker ([OwnChecker]): `FLAG_SECURE` from the tap
 * that puts another window over this one (the camera's request, the capture, the photo picker, an app for the selected
 * text), before anything is launched, until its answer or the screen is in front again, and through a recreation. Each
 * way back has its test: a flag left on would take from the person their own screenshot of a result. What the recents
 * image then holds is measured on the emulators (`recents_thumbnail case=permission_dialog_…`, `case=photo_picker_…`,
 * `case=process_text_app_…` and `case=home_after_the_scan_tap_…`).
 */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [35],
    application = Application::class,
    shadows = [RecentsScreenshotShadow::class],
)
class LaunchCoverTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val fakes = EntryFakes()
    private val entries: List<Pair<Class<out ComponentActivity>, Intent>> =
        listOf(
            ProcessTextActivity::class.java to
                Intent(Intent.ACTION_PROCESS_TEXT).putExtra(Intent.EXTRA_PROCESS_TEXT, "https://ejemplo.test"),
            ShareActivity::class.java to
                Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test"),
            OwnChecker::class.java to Intent(),
        ).map { (entry, intent) -> entry to intent.setType("text/plain") }

    @Before
    fun seams() {
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.DANGER), null)
        fakes.install()
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, true)
    }

    @After
    fun noSeams() = fakes.uninstall()

    private fun secure(activity: ComponentActivity): Boolean =
        activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    private fun tap(label: Int) {
        compose.onNodeWithText(context.getString(label)).performSemanticsAction(SemanticsActions.OnClick)
        compose.waitForIdle()
    }

    private fun <A : ComponentActivity> opened(
        entry: Class<A>,
        intent: Intent,
    ): ActivityController<A> {
        // An earlier refusal of the same test: Android would ask to explain first.
        shadowOf(context.packageManager).setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, false)
        return Robolectric.buildActivity(entry, intent).setup().also { compose.waitForIdle() }
    }

    /** The dialog on top: this screen paused, then without the focus. */
    private fun ActivityController<*>.underTheDialog() {
        pause()
        windowFocusChanged(false)
        compose.waitForIdle()
    }

    private fun ActivityController<*>.inFrontAgain() {
        resume()
        windowFocusChanged(true)
        compose.waitForIdle()
    }

    private fun answer(
        activity: ComponentActivity,
        granted: Boolean,
        askAgain: Boolean,
        requestCode: Int = shadowOf(activity).lastRequestedPermission.requestCode,
    ) {
        shadowOf(activity.packageManager).setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, askAgain)
        val result = if (granted) PackageManager.PERMISSION_GRANTED else PackageManager.PERMISSION_DENIED
        @Suppress("DEPRECATION") // ComponentActivity hands it to the activity result registry.
        activity.onRequestPermissionsResult(requestCode, arrayOf(Manifest.permission.CAMERA), intArrayOf(result))
        ReflectionHelpers.setField(activity, "mHasCurrentPermissionsRequest", false)
        compose.waitForIdle()
    }

    /**
     * As Android recreates it: resumed for a moment; with a dialog on top, paused at once and never focused. A
     * [rotation] keeps the view models; the end of the process does not.
     */
    private fun <A : ComponentActivity> ActivityController<A>.recreated(
        intent: Intent,
        dialogOnTop: Boolean,
        rotation: Boolean = true,
        beforeItIsShown: (A) -> Unit = {},
    ): ActivityController<A> {
        val state = Bundle()
        if (!dialogOnTop) pause()
        stop().saveInstanceState(state)
        val next = Robolectric.buildActivity(get().javaClass, intent)
        if (rotation) {
            ReflectionHelpers.setField(get(), "mChangingConfigurations", true)
            val kept = ReflectionHelpers.callInstanceMethod<Any>(get(), "retainNonConfigurationInstances")
            ReflectionHelpers.setField(next.get(), "mLastNonConfigurationInstances", kept)
        }
        destroy()
        next
            .create(state)
            .start()
            .restoreInstanceState(state)
            .postCreate(state)
        beforeItIsShown(next.get())
        next.resume()
        if (dialogOnTop) next.pause()
        next.visible()
        next.windowFocusChanged(!dialogOnTop)
        compose.waitForIdle()
        return next
    }

    @Test
    fun flag_is_set_from_the_tap_and_cleared_by_a_refusal_or_after_the_capture_of_a_grant() {
        for ((entry, intent) in entries) {
            for ((granted, askAgain) in listOf(false to true, false to false, true to false)) {
                val case = "${entry.simpleName} granted=$granted askAgain=$askAgain"
                val controller = opened(entry, intent)
                val activity = controller.get()
                assertFalse("$case: before", secure(activity))

                tap(R.string.check_qr_scan)
                assertNotNull(case, shadowOf(activity).lastRequestedPermission)
                assertTrue("$case: asked", secure(activity))
                controller.underTheDialog()
                assertTrue("$case: under the dialog", secure(activity))

                answer(activity, granted, askAgain)
                assertEquals("$case: answered; granted, the capture starts", granted, secure(activity))
                // Android resumes this screen for a moment before the capture is on top: no gap there either.
                controller.inFrontAgain()
                assertEquals("$case: in front again", granted, secure(activity))
                if (granted) {
                    val code = captureStarted(activity)
                    controller.underTheDialog()
                    assertTrue("$case: under the capture", secure(activity))
                    resultReturns(activity, code, Activity.RESULT_CANCELED, null)
                    assertFalse("$case: the capture returned", secure(activity))
                }
                controller.pause().stop().destroy()
            }
        }
    }

    @Test
    fun flag_is_set_after_the_explanation_and_cleared_when_refused_for_good() {
        val (entry, intent) = entries.first()
        val controller = opened(entry, intent)
        val activity = controller.get()
        shadowOf(activity.packageManager).setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, true)
        tap(R.string.check_qr_scan)
        assertTrue("from the tap, the app's own explanation too", secure(activity))
        // Home and back with the explanation open, which has the focus.
        controller.underTheDialog()
        controller.resume()
        compose.waitForIdle()
        assertTrue("still explaining", secure(activity))

        tap(R.string.check_camera_rationale_continue)
        // The explanation closed: this window has the focus again before Android's dialog takes it.
        controller.windowFocusChanged(false)
        controller.windowFocusChanged(true)
        compose.waitForIdle()
        assertTrue("asked", secure(activity))
        controller.underTheDialog()
        assertTrue("under the dialog", secure(activity))
        answer(activity, granted = false, askAgain = false)
        assertFalse("refused for good", secure(activity))
        controller.inFrontAgain()

        tap(R.string.check_qr_scan)
        assertFalse("nothing is asked any more", secure(activity))
    }

    @Test
    fun an_explanation_left_clears_the_flag() {
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            val packages = shadowOf(context.packageManager)
            packages.setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, true)
            tap(R.string.check_qr_scan)
            assertTrue(entry.simpleName, secure(controller.get()))
            tap(R.string.check_camera_rationale_not_now)
            assertFalse("${entry.simpleName}: not now", secure(controller.get()))

            tap(R.string.check_qr_scan)
            assertTrue(entry.simpleName, secure(controller.get()))
            val next = controller.recreated(intent, dialogOnTop = false)
            assertFalse("${entry.simpleName}: recreated without it", secure(next.get()))
            next.pause().stop().destroy()
        }
    }

    // ---- the capture, with the permission already granted ----

    /** «Escanear QR» tapped and the capture on top; the request code its result comes with. */
    private fun captureOver(controller: ActivityController<out ComponentActivity>): Int {
        val activity = controller.get()
        val name = activity.javaClass.simpleName
        assertFalse("$name: before", secure(activity))
        tap(R.string.check_qr_scan)
        val code = captureStarted(activity)
        assertTrue("$name: tapped", secure(activity))
        controller.underTheDialog()
        assertTrue("$name: under the capture", secure(activity))
        return code
    }

    private fun captureStarted(activity: ComponentActivity): Int {
        val started = checkNotNull(shadowOf(activity).nextStartedActivityForResult) { "no capture started" }
        assertEquals(ScanCaptureActivity::class.java.name, started.intent.component?.className)
        return started.requestCode
    }

    /** As `ComponentActivity.onActivityResult` hands it on; Android calls it before this screen is resumed. */
    private fun resultReturns(
        activity: ComponentActivity,
        requestCode: Int,
        resultCode: Int,
        data: Intent?,
    ) {
        activity.activityResultRegistry.dispatchResult(requestCode, resultCode, data)
        compose.waitForIdle()
    }

    private fun grantCamera() =
        shadowOf(context.applicationContext as Application)
            .grantPermissions(Manifest.permission.CAMERA)

    /** On the three screens: the capture returns with [resultCode] and [data], and the flag goes with its result. */
    private fun clearedWhenTheCaptureReturns(
        resultCode: Int,
        data: Intent? = null,
    ) {
        grantCamera()
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            val code = captureOver(controller)
            resultReturns(controller.get(), code, resultCode, data)
            assertFalse("${entry.simpleName}: returned", secure(controller.get()))
            controller.inFrontAgain()
            assertFalse("${entry.simpleName}: in front again", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun a_code_read_clears_the_flag() {
        val read = Intent().putExtra(Intents.Scan.RESULT, "https://ejemplo.test")
        clearedWhenTheCaptureReturns(Activity.RESULT_OK, read.putExtra(Intents.Scan.RESULT_FORMAT, LIVE_QR_FORMAT))
    }

    /** The capture ends itself without a code: the library's cancelled result, with its intent. */
    @Test
    fun a_cancelled_capture_clears_the_flag() = clearedWhenTheCaptureReturns(Activity.RESULT_CANCELED, Intent())

    /** Back: Android's own cancelled result, without one. */
    @Test
    fun back_from_the_capture_clears_the_flag() = clearedWhenTheCaptureReturns(Activity.RESULT_CANCELED)

    @Test
    fun a_camera_failure_clears_the_flag() = clearedWhenTheCaptureReturns(LIVE_QR_RESULT_CAMERA_ERROR)

    @Test
    fun no_camera_clears_the_flag() = clearedWhenTheCaptureReturns(LIVE_QR_RESULT_NO_CAMERA)

    /** The capture dropped with its process, and no result ever: only being in front again tells. */
    @Test
    fun the_death_of_the_scan_process_clears_the_flag() {
        grantCamera()
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            captureOver(controller)
            controller.resume()
            compose.waitForIdle()
            assertTrue("${entry.simpleName}: resumed under something", secure(controller.get()))
            controller.windowFocusChanged(true)
            compose.waitForIdle()
            assertFalse("${entry.simpleName}: in front again", secure(controller.get()))
            tap(R.string.check_qr_scan)
            captureStarted(controller.get())
            assertTrue("${entry.simpleName}: and the button works again", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun recreated_under_the_capture_keeps_the_flag_until_it_returns() {
        grantCamera()
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            val code = captureOver(controller)
            val next = controller.recreated(intent, dialogOnTop = true)
            assertTrue("${entry.simpleName}: recreated under the capture", secure(next.get()))
            resultReturns(next.get(), code, Activity.RESULT_CANCELED, null)
            assertFalse("${entry.simpleName}: returned", secure(next.get()))
            next.pause().stop().destroy()
        }
    }

    /** Android ended this screen under the capture, and makes it again because the capture returned. */
    @Test
    fun recreated_after_the_capture_returned_has_no_flag() {
        grantCamera()
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            val code = captureOver(controller)
            // Not focused yet: the result alone clears it.
            val next =
                controller.recreated(intent, dialogOnTop = true) {
                    it.activityResultRegistry.dispatchResult(code, Activity.RESULT_CANCELED, null)
                }
            assertFalse("${entry.simpleName}: its result was waiting", secure(next.get()))
            next.inFrontAgain()
            val after = next.recreated(intent, dialogOnTop = false)
            assertFalse("${entry.simpleName}: recreated later", secure(after.get()))
            after.pause().stop().destroy()
        }
    }

    @Test
    fun a_capture_that_cannot_be_started_leaves_no_flag() {
        grantCamera()
        shadowOf(context.packageManager).removeActivity(ComponentName(context, ScanCaptureActivity::class.java))
        shadowOf(context.applicationContext as Application).checkActivities(true)
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            val activity = controller.get()
            tap(R.string.check_qr_scan)
            assertNull("${entry.simpleName}: started", shadowOf(activity).nextStartedActivityForResult)
            compose.onNodeWithText(context.getString(R.string.check_qr_camera_failed)).assertExists()
            assertFalse("${entry.simpleName}: not started", secure(activity))
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun a_second_tap_starts_no_second_capture() {
        grantCamera()
        val (entry, intent) = entries.first()
        val activity = opened(entry, intent).get()
        tap(R.string.check_qr_scan)
        captureStarted(activity)
        tap(R.string.check_qr_scan)
        assertNull(shadowOf(activity).nextStartedActivityForResult)
        assertTrue(secure(activity))
    }

    /** The image button and this one tapped almost together: the tap comes when the screen is already paused. */
    @Test
    fun a_tap_when_already_paused_does_nothing() {
        grantCamera()
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            // Read before the pause: the rule does not find the nodes of a paused screen.
            val button = compose.onNodeWithText(context.getString(R.string.check_qr_scan)).fetchSemanticsNode()
            val click = checkNotNull(button.config[SemanticsActions.OnClick].action)
            controller.underTheDialog()
            assertTrue("${entry.simpleName}: taken", click())
            compose.waitForIdle()
            assertNull("${entry.simpleName}: started", shadowOf(controller.get()).nextStartedActivityForResult)
            assertFalse("${entry.simpleName}: covered", secure(controller.get()))
            controller.inFrontAgain()
            // The next tap, in front, scans.
            captureOver(controller)
            controller.pause().stop().destroy()
        }
    }

    /** The focus alone, lost and back before the capture is on top, is not the way back. */
    @Test
    fun the_focus_back_without_a_pause_keeps_the_flag() {
        grantCamera()
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            tap(R.string.check_qr_scan)
            controller.windowFocusChanged(false)
            compose.waitForIdle()
            controller.windowFocusChanged(true)
            compose.waitForIdle()
            assertTrue(entry.simpleName, secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    // ---- the photo picker ----

    /** «Elegir imagen con QR» tapped and the picker on top; the request code its result comes with. */
    private fun pickerOver(controller: ActivityController<out ComponentActivity>): Int {
        val activity = controller.get()
        val name = activity.javaClass.simpleName
        assertFalse("$name: before", secure(activity))
        tap(R.string.check_pick_image)
        val started = checkNotNull(shadowOf(activity).nextStartedActivityForResult) { "$name: no picker started" }
        assertEquals(MediaStore.ACTION_PICK_IMAGES, started.intent.action)
        assertTrue("$name: tapped", secure(activity))
        controller.underTheDialog()
        assertTrue("$name: under the picker", secure(activity))
        return started.requestCode
    }

    /** On the three screens: the picker returns with [resultCode] and [data], and the flag goes with its result. */
    private fun clearedWhenThePickerReturns(
        resultCode: Int,
        data: Intent? = null,
    ) {
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            val code = pickerOver(controller)
            resultReturns(controller.get(), code, resultCode, data)
            assertFalse("${entry.simpleName}: returned", secure(controller.get()))
            controller.inFrontAgain()
            assertFalse("${entry.simpleName}: in front again", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    @Test
    fun an_image_chosen_clears_the_flag() {
        clearedWhenThePickerReturns(Activity.RESULT_OK, Intent().setData(Uri.parse(IMAGE)))
        assertEquals("each one was read", entries.size, fakes.calls.count { it == "read:$IMAGE" })
    }

    /** The picker's own cancelled result, with its intent. */
    @Test
    fun a_cancelled_picker_clears_the_flag() = clearedWhenThePickerReturns(Activity.RESULT_CANCELED, Intent())

    /** Back: Android's own cancelled result, without one. */
    @Test
    fun back_from_the_picker_clears_the_flag() = clearedWhenThePickerReturns(Activity.RESULT_CANCELED)

    @Test
    fun a_phone_without_a_picker_is_left_without_the_flag() {
        shadowOf(context.applicationContext as Application).checkActivities(true)
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            tap(R.string.check_pick_image)
            assertNull("${entry.simpleName}: started", shadowOf(controller.get()).nextStartedActivityForResult)
            assertFalse("${entry.simpleName}: not started", secure(controller.get()))
            controller.pause().stop().destroy()
        }
    }

    /**
     * A rotation or the end of this process under the picker: covered until its answer, and not after it. The share
     * is not a checker any more after the end of the process: it opens empty, on the file results.
     */
    @Test
    fun recreated_under_the_picker_keeps_the_flag_until_it_returns() {
        for (rotation in listOf(true, false)) {
            for ((entry, intent) in entries.filter { rotation || it.first != ShareActivity::class.java }) {
                val case = "${entry.simpleName} rotation=$rotation"
                val controller = opened(entry, intent)
                val code = pickerOver(controller)
                val next = controller.recreated(intent, dialogOnTop = true, rotation = rotation)
                assertTrue("$case: recreated under the picker", secure(next.get()))
                resultReturns(next.get(), code, Activity.RESULT_CANCELED, null)
                assertFalse("$case: returned", secure(next.get()))
                next.inFrontAgain()
                val after = next.recreated(intent, dialogOnTop = false, rotation = rotation)
                assertFalse("$case: recreated later", secure(after.get()))
                after.pause().stop().destroy()
            }
        }
    }

    /** The end of the picker's process: no result ever, only being in front again tells. */
    @Test
    fun the_death_of_the_picker_clears_the_flag() {
        for ((entry, intent) in entries) {
            val controller = opened(entry, intent)
            pickerOver(controller)
            controller.resume()
            compose.waitForIdle()
            assertTrue("${entry.simpleName}: resumed under something", secure(controller.get()))
            controller.windowFocusChanged(true)
            compose.waitForIdle()
            assertFalse("${entry.simpleName}: in front again", secure(controller.get()))
            pickerOver(controller)
            controller.pause().stop().destroy()
        }
    }

    /** One window at a time: with two on top, the way back of the first would uncover this one under the second. */
    @Test
    fun the_two_buttons_tapped_together_launch_only_the_first() {
        grantCamera()
        for ((entry, intent) in entries) {
            for ((first, second) in listOf(PICK to SCAN, SCAN to PICK, PICK to PICK)) {
                val controller = opened(entry, intent)
                tap(first)
                assertNotNull(shadowOf(controller.get()).nextStartedActivityForResult)
                tap(second)
                assertNull(entry.simpleName, shadowOf(controller.get()).nextStartedActivityForResult)
                assertTrue(entry.simpleName, secure(controller.get()))
                controller.pause().stop().destroy()
            }
        }
    }

    // ---- another app for the text selected in the field ----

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
        field.performSemanticsAction(SemanticsActions.SetSelection) { it(0, TEXT.length, false) }
        compose.waitForIdle()
        assertTrue("${entry.simpleName}: ${toolbar.offered()}", READER in toolbar.offered())
        assertFalse("${entry.simpleName}: selected", secure(controller.get()))
        return controller to toolbar
    }

    /** Taps the entry of the other app in the selection's toolbar, which starts it over this screen. */
    private fun SelectionToolbar.openTheOtherApp() {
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
            pickerOver(controller)
            controller.pause().stop().destroy()
        }
    }

    // ---- the permission request ----

    @Test
    fun recreation_keeps_the_flag_as_it_was() {
        for ((entry, intent) in entries) recreates(entry, intent)
    }

    private fun <A : ComponentActivity> recreates(
        entry: Class<A>,
        intent: Intent,
    ) {
        val name = entry.simpleName
        val plain = opened(entry, intent).recreated(intent, dialogOnTop = false)
        assertFalse("$name: nothing asked", secure(plain.get()))

        tap(R.string.check_qr_scan)
        val code = shadowOf(plain.get()).lastRequestedPermission.requestCode
        plain.underTheDialog()
        val first = plain.recreated(intent, dialogOnTop = true)
        assertTrue("$name: recreated under the dialog", secure(first.get()))
        val second = first.recreated(intent, dialogOnTop = true)
        assertTrue("$name: and once more", secure(second.get()))

        answer(second.get(), granted = false, askAgain = true, requestCode = code)
        assertFalse("$name: the answer reaches the new screen", secure(second.get()))
        second.inFrontAgain()
        val after = second.recreated(intent, dialogOnTop = false)
        assertFalse("$name: recreated after the answer", secure(after.get()))
        after.pause().stop().destroy()
    }

    @Test
    fun the_end_of_the_process_keeps_the_flag_until_the_answer() {
        val (entry, intent) = entries.first()
        val controller = opened(entry, intent)
        tap(R.string.check_qr_scan)
        val code = shadowOf(controller.get()).lastRequestedPermission.requestCode
        controller.underTheDialog()
        val next = controller.recreated(intent, dialogOnTop = true, rotation = false)
        assertTrue("under the dialog", secure(next.get()))
        answer(next.get(), granted = false, askAgain = true, requestCode = code)
        assertFalse("answered", secure(next.get()))
        next.inFrontAgain()
        val plain = next.recreated(intent, dialogOnTop = false, rotation = false)
        assertFalse("nothing asked", secure(plain.get()))
    }

    @Test
    fun a_request_that_never_answers_leaves_no_flag() {
        val (entry, intent) = entries.first()
        val controller = opened(entry, intent)
        tap(R.string.check_qr_scan)
        controller.underTheDialog()
        // Home and back with the dialog still there: no focus, still covered.
        controller
            .stop()
            .restart()
            .start()
            .resume()
        compose.waitForIdle()
        assertTrue("the dialog is still there", secure(controller.get()))

        controller.pause()
        controller.inFrontAgain()
        assertFalse("the dialog is gone", secure(controller.get()))
        ReflectionHelpers.setField(controller.get(), "mHasCurrentPermissionsRequest", false)
        val first = shadowOf(controller.get()).lastRequestedPermission
        tap(R.string.check_qr_scan)
        assertTrue("and the button asks again", first !== shadowOf(controller.get()).lastRequestedPermission)
        assertTrue(secure(controller.get()))
    }

    @Test
    fun a_second_tap_while_asking_neither_asks_nor_uncovers() {
        val (entry, intent) = entries.first()
        val activity = opened(entry, intent).get()
        tap(R.string.check_qr_scan)
        val first = shadowOf(activity).lastRequestedPermission
        tap(R.string.check_qr_scan)
        assertSame(first, shadowOf(activity).lastRequestedPermission)
        assertTrue(secure(activity))
    }

    /** The app's own screen ([CheckRoute] in `MainActivity`): set before the launch, and cleared if it is left. */
    @Test
    fun flag_is_set_before_the_launch_and_cleared_when_the_screen_is_left() {
        val activity = Robolectric.buildActivity(ComponentActivity::class.java).setup().get()
        val atLaunch = mutableListOf<Boolean>()
        val registry =
            object : ActivityResultRegistry() {
                override fun <I, O> onLaunch(
                    requestCode: Int,
                    contract: ActivityResultContract<I, O>,
                    input: I,
                    options: ActivityOptionsCompat?,
                ) {
                    atLaunch += secure(activity)
                }
            }
        val owner =
            object : ActivityResultRegistryOwner {
                override val activityResultRegistry = registry
            }
        val checker = mutableStateOf(true)
        activity.setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides owner) {
                AuroraTheme { if (checker.value) CheckRoute(CheckFakes().vm(), ZxingLiveQrScan(), {}) }
            }
        }
        compose.waitForIdle()
        tap(R.string.check_qr_scan)
        assertEquals("the permission request", listOf(true), atLaunch)

        checker.value = false
        compose.waitForIdle()
        assertFalse("another screen of the app", secure(activity))

        grantCamera()
        checker.value = true
        compose.waitForIdle()
        tap(R.string.check_qr_scan)
        assertEquals("the capture", listOf(true, true), atLaunch)
        checker.value = false
        compose.waitForIdle()
        assertFalse("another screen, the capture launched", secure(activity))
    }

    private companion object {
        const val IMAGE = "content://media/picker/0/1"
        const val READER = "Lector"
        const val TEXT = "https://ejemplo.test/seleccionado"
        val PICK = R.string.check_pick_image
        val SCAN = R.string.check_qr_scan
    }
}

/** The checker as `MainActivity` shows it ([CheckRoute]), without the rest of the app, which needs its graph. */
internal class OwnChecker : ComponentActivity() {
    private val model by viewModels<CheckViewModel> { CheckEntry.factory(application) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { AuroraTheme { CheckRoute(model, ZxingLiveQrScan(), {}) } }
    }
}
