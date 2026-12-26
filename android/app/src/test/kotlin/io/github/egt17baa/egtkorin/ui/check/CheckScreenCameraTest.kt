// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.ComponentActivity
import androidx.annotation.StringRes
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckLevel
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.scan.zxing.ScanCaptureActivity
import io.github.egt17baa.egtkorin.scan.zxing.ZxingLiveQrScan
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

/**
 * «Escanear QR» and the camera permission (Plan 5c Task 22): the button only with a camera, the system dialog before
 * the scanner, never asked in a loop, and the fallback sentence when refused (Robolectric, Spanish).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es")
class CheckScreenCameraTest {
    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val fakes = CheckFakes()
    private val activity get() = rule.activity

    private fun str(
        @StringRes id: Int,
    ): String = activity.getString(id)

    private fun route(vm: CheckViewModel) = rule.setContent { AuroraTheme { CheckRoute(vm, ZxingLiveQrScan(), {}) } }

    private fun shown(text: String): Boolean =
        rule
            .onAllNodesWithText(text, substring = true)
            .fetchSemanticsNodes()
            .isNotEmpty()

    private fun assertShown(text: String) = assertTrue("not shown: $text", shown(text))

    private fun assertNotShown(text: String) = assertFalse("shown: $text", shown(text))

    private fun assertNoLevelHeading() {
        val headings =
            listOf(
                R.string.check_level_danger,
                R.string.check_level_caution,
                R.string.check_level_caution_incomplete,
                R.string.check_level_no_match,
                R.string.check_level_unchecked,
                R.string.check_level_nothing_found,
            )
        for (id in headings) assertNotShown(str(id))
    }

    private fun labelOf(node: SemanticsNode): String =
        node.config
            .getOrNull(SemanticsProperties.Text)
            .orEmpty()
            .joinToString(" ") + node.config.getOrNull(SemanticsProperties.ContentDescription).orEmpty()

    private fun withCamera(on: Boolean) =
        shadowOf(activity.packageManager)
            .setSystemFeature(PackageManager.FEATURE_CAMERA_ANY, on)

    private fun answerCamera(
        granted: Boolean,
        askAgain: Boolean,
    ) {
        val request = shadowOf(activity).lastRequestedPermission
        assertNotNull(request)
        shadowOf(activity.packageManager).setShouldShowRequestPermissionRationale(Manifest.permission.CAMERA, askAgain)
        if (granted) shadowOf(activity.application).grantPermissions(Manifest.permission.CAMERA)
        val result = if (granted) PackageManager.PERMISSION_GRANTED else PackageManager.PERMISSION_DENIED
        val camera = arrayOf(Manifest.permission.CAMERA)
        @Suppress("DEPRECATION") // ComponentActivity hands it to the activity result registry.
        activity.onRequestPermissionsResult(request!!.requestCode, camera, intArrayOf(result))
        // What Android's own dispatch does after an answer: without it, the next request is answered at once, empty.
        ReflectionHelpers.setField(activity, "mHasCurrentPermissionsRequest", false)
        rule.waitForIdle()
    }

    private fun scanStarted(): Boolean {
        val shadow = shadowOf(activity)
        while (true) {
            val intent = shadow.nextStartedActivity ?: return false
            if (intent.component?.className == ScanCaptureActivity::class.java.name) return true
        }
    }

    @Test
    fun scan_button_absent_without_camera_feature() {
        withCamera(false)
        route(fakes.vm())

        assertNotShown(str(R.string.check_qr_scan))
        assertNotShown(str(R.string.check_camera_privacy))
        assertShown(str(R.string.check_pick_image))
    }

    /** Beside the button and before any tap: the button stays as it was, and one tap still goes to the camera. */
    @Test
    fun what_the_camera_does_is_said_beside_the_button_before_it_opens() {
        withCamera(true)
        shadowOf(activity.application).grantPermissions(Manifest.permission.CAMERA)
        route(fakes.vm())

        val button = rule.onNodeWithText(str(R.string.check_qr_scan)).getUnclippedBoundsInRoot()
        val said = rule.onNodeWithText(str(R.string.check_camera_privacy)).getUnclippedBoundsInRoot()
        assertTrue("$button $said", said.top >= button.bottom)
        assertTrue("$button $said", said.top - button.bottom < 32.dp)
        assertFalse(scanStarted())

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        assertTrue(scanStarted())
    }

    @Test
    fun scan_button_present_with_a_camera() {
        withCamera(true)
        route(fakes.vm())

        assertShown(str(R.string.check_qr_scan))
    }

    @Test
    fun scan_tap_asks_camera_permission_before_the_scanner() {
        withCamera(true)
        route(fakes.vm())

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()

        val request = shadowOf(activity).lastRequestedPermission
        assertNotNull(request)
        assertEquals(listOf(Manifest.permission.CAMERA), request!!.requestedPermissions.toList())
        assertFalse(scanStarted())

        answerCamera(granted = true, askAgain = false)

        assertTrue(scanStarted())
    }

    @Test
    fun granted_camera_launches_the_scanner_at_once() {
        withCamera(true)
        shadowOf(activity.application).grantPermissions(Manifest.permission.CAMERA)
        route(fakes.vm())

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()

        assertNull(shadowOf(activity).lastRequestedPermission)
        assertTrue(scanStarted())
    }

    @Test
    fun live_scan_is_launched_only_by_the_scan_button() {
        withCamera(true)
        shadowOf(activity.application).grantPermissions(Manifest.permission.CAMERA)
        fakes.textResult = CheckResult.Done(outcome(CheckLevel.NO_MATCH), null)
        val vm = fakes.vm()
        route(vm)
        rule.waitForIdle()
        assertFalse(scanStarted())

        vm.setText("https://ejemplo.test")
        rule.onNodeWithText(str(R.string.check_paste)).performClick()
        rule.onNodeWithText(str(R.string.check_run)).performClick()
        rule.onNodeWithText(str(R.string.check_pick_image)).performClick()
        rule.waitForIdle()

        assertFalse(scanStarted())
        val scanners =
            rule
                .onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.OnClick))
                .fetchSemanticsNodes()
                .filter { str(R.string.check_qr_scan) in labelOf(it) }
        assertEquals(1, scanners.size)
    }

    @Test
    fun denied_permission_falls_back_to_picker() {
        withCamera(true)
        route(fakes.vm())

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        answerCamera(granted = false, askAgain = true)

        assertShown(str(R.string.check_qr_no_camera_permission))
        assertShown(str(R.string.check_pick_image))
        assertNoLevelHeading()
        assertFalse(scanStarted())
    }

    @Test
    fun permanently_denied_falls_back_without_asking_again() {
        withCamera(true)
        route(fakes.vm())
        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        answerCamera(granted = false, askAgain = true)
        // Asked again after the explanation, and refused for good: Android no longer asks to explain.
        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        rule.onNodeWithText(str(R.string.check_camera_rationale_continue)).performClick()
        rule.waitForIdle()
        answerCamera(granted = false, askAgain = false)
        val first = shadowOf(activity).lastRequestedPermission

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        rule.waitForIdle()

        assertSame(first, shadowOf(activity).lastRequestedPermission)
        assertShown(str(R.string.check_qr_no_camera_permission))
        assertFalse(scanStarted())
    }

    /** Review of Task 22, M-2: the system dialog closed without a choice: the button asks again, once per tap. */
    @Test
    fun dismissed_permission_dialog_can_be_asked_again_from_the_button() {
        withCamera(true)
        route(fakes.vm())
        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        answerCamera(granted = false, askAgain = false)
        val first = shadowOf(activity).lastRequestedPermission
        assertShown(str(R.string.check_qr_no_camera_permission))

        rule.onNodeWithText(str(R.string.check_qr_scan)).performClick()
        rule.waitForIdle()

        val second = shadowOf(activity).lastRequestedPermission
        assertNotNull(second)
        assertTrue(first !== second)
        assertFalse(scanStarted())
    }
}
