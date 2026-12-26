// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performSemanticsAction
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * A frame of [activity] committed: Robolectric has no renderer that tells it, so what waits for one is run here as
 * `ViewRootImpl` does, all of it and once.
 */
internal fun commitFrame(activity: Activity) {
    ReflectionHelpers
        .callInstanceMethod<List<Runnable>?>(activity.window.decorView.viewTreeObserver, "captureFrameCommitCallbacks")
        .orEmpty()
        .forEach(Runnable::run)
}

/**
 * The three screens with a checked text (the two system entries and the app's own checker, [OwnChecker]), and what
 * Android does to them when a window opens over one: for the tests of [LaunchCover].
 */
@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [35],
    application = Application::class,
    shadows = [RecentsScreenshotShadow::class],
)
abstract class CoveredScreens {
    @get:Rule
    val compose = createEmptyComposeRule()

    protected val context: Context get() = ApplicationProvider.getApplicationContext()
    internal val fakes = EntryFakes()
    protected val entries: List<Pair<Class<out ComponentActivity>, Intent>> =
        listOf(
            ProcessTextActivity::class.java to
                Intent(Intent.ACTION_PROCESS_TEXT).putExtra(Intent.EXTRA_PROCESS_TEXT, "https://ejemplo.test"),
            ShareActivity::class.java to
                Intent(Intent.ACTION_SEND).putExtra(Intent.EXTRA_TEXT, "https://ejemplo.test"),
            OwnChecker::class.java to Intent(),
        ).map { (entry, intent) -> entry to intent.setType("text/plain") }

    @Before
    fun seams() {
        fakes.textResult = doneNow(outcome(CheckLevel.DANGER))
        fakes.install()
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, true)
    }

    @After
    fun noSeams() = fakes.uninstall()

    protected fun secure(activity: ComponentActivity): Boolean =
        activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    /** The screen opened last: the one whose frames [frame] commits. */
    protected lateinit var front: ComponentActivity

    protected fun grantCamera() {
        shadowOf(context.applicationContext as Application).grantPermissions(Manifest.permission.CAMERA)
    }

    /** The answer to the camera's request, as Android gives it to [activity]. */
    protected fun answer(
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

    /** A tap and the two frames that what it launches waits for. */
    protected fun tap(label: Int) {
        tapWithNoFrame(label)
        twoFrames()
    }

    /** The tap alone: Android has not drawn this screen since. */
    protected fun tapWithNoFrame(label: Int) {
        compose.onNodeWithText(context.getString(label)).performSemanticsAction(SemanticsActions.OnClick)
        compose.waitForIdle()
    }

    protected fun twoFrames() = repeat(2) { frame() }

    /** A frame of [front] committed. */
    protected fun frame() {
        commitFrame(front)
        compose.waitForIdle()
    }

    protected fun <A : ComponentActivity> opened(
        entry: Class<A>,
        intent: Intent,
    ): ActivityController<A> {
        // An earlier refusal of the same test: Android would ask to explain first.
        shadowOf(context.packageManager).setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, false)
        return Robolectric.buildActivity(entry, intent).setup().also {
            front = it.get()
            compose.waitForIdle()
        }
    }

    /** The dialog on top: this screen paused, then without the focus. */
    protected fun ActivityController<*>.underTheDialog() {
        pause()
        windowFocusChanged(false)
        compose.waitForIdle()
    }

    protected fun ActivityController<*>.inFrontAgain() {
        resume()
        windowFocusChanged(true)
        compose.waitForIdle()
    }

    /**
     * As Android recreates it: resumed for a moment; with a dialog on top, paused at once and never focused. A
     * [rotation] keeps the view models; the end of the process does not.
     */
    protected fun <A : ComponentActivity> ActivityController<A>.recreated(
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
        front = next.get()
        compose.waitForIdle()
        return next
    }
}
