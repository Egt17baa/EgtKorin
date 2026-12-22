// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performSemanticsAction
import androidx.core.app.ActivityOptionsCompat
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
 * [CameraAskCover] on the real system entries: `FLAG_SECURE` from before the request for the camera is launched until
 * its answer, and through a recreation. What the recents image then holds is measured on the emulators
 * (`recents_thumbnail case=permission_dialog_…`).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class, shadows = [RecentsScreenshotShadow::class])
class CameraAskCoverTest {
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
        next.create(state).start().restoreInstanceState(state).postCreate(state)
        next.resume()
        if (dialogOnTop) next.pause()
        next.visible()
        next.windowFocusChanged(!dialogOnTop)
        compose.waitForIdle()
        return next
    }

    @Test
    fun flag_is_set_while_the_camera_is_asked_for_and_cleared_by_every_answer() {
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
                assertFalse("$case: answered", secure(activity))
                controller.inFrontAgain()
                assertFalse("$case: in front again", secure(activity))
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
        assertFalse("the app's own explanation needs no cover", secure(activity))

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
        controller.stop().restart().start().resume()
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
        assertEquals(listOf(true), atLaunch)

        checker.value = false
        compose.waitForIdle()
        assertFalse("another screen of the app", secure(activity))
    }
}
