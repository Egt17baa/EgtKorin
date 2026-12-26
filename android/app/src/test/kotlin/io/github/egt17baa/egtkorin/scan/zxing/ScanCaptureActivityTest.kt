// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan.zxing

import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.TextView
import com.google.zxing.BarcodeFormat
import com.google.zxing.DecodeHintType
import com.google.zxing.Result
import com.google.zxing.ResultMetadataType
import com.google.zxing.ResultPoint
import com.google.zxing.client.android.BeepManager
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.CameraPreview
import com.journeyapps.barcodescanner.SourceData
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowAlertDialog
import org.robolectric.shadows.ShadowLooper
import java.util.concurrent.TimeUnit
import com.google.zxing.client.android.R as ZxingR

/**
 * The capture activity itself (Plan 5c Task 21b, design A): the wiring is read from the
 * activity's own view and manager after `onCreate`, never from the starting intent or from a factory the test builds.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ScanCaptureActivityTest {
    private fun ready(): ScanCaptureActivity {
        ScanTesting.grantCamera()
        ScanTesting.addCamera()
        return ScanTesting.created().get()
    }

    @Test
    fun capture_window_is_secure_and_not_in_recents() {
        val activity = ready()

        assertTrue(activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        val info = activity.packageManager.getActivityInfo(ComponentName(activity, ScanCaptureActivity::class.java), 0)
        assertTrue(info.flags and ActivityInfo.FLAG_EXCLUDE_FROM_RECENTS != 0)
        assertEquals("${activity.packageName}:scan", info.processName)
        assertFalse(info.exported)
        assertTrue(activity.captureView!!.filterTouchesWhenObscured)
    }

    @Test
    fun library_capture_activity_is_not_in_the_merged_manifest() {
        val pm = ScanTesting.app.packageManager
        assertThrows(PackageManager.NameNotFoundException::class.java) {
            pm.getActivityInfo(ComponentName(ScanTesting.app, "com.journeyapps.barcodescanner.CaptureActivity"), 0)
        }
    }

    @Test
    fun capture_without_permission_returns_no_permission_without_asking() {
        ScanTesting.addCamera()
        val activity = ScanTesting.created().get()

        assertEquals(ScanCaptureActivity.RESULT_NO_PERMISSION, shadowOf(activity).resultCode)
        assertTrue(activity.isFinishing)
        assertNull(shadowOf(activity).lastRequestedPermission)
        assertEquals(LiveQrResult.NoPermission, parsed(activity))
    }

    @Test
    fun capture_without_any_camera_returns_no_camera() {
        ScanTesting.grantCamera()
        val activity = ScanTesting.created().get()

        assertEquals(ScanCaptureActivity.RESULT_NO_CAMERA, shadowOf(activity).resultCode)
        assertTrue(activity.isFinishing)
        assertNull(shadowOf(activity).lastRequestedPermission)
        assertEquals(LiveQrResult.NoCamera, parsed(activity))
    }

    @Test
    fun no_library_object_on_refusal_paths() {
        ScanTesting.addCamera()
        val noPermission = ScanTesting.created().get()
        ScanTesting.grantCamera()
        val withCamera = ScanTesting.created().get()

        assertNull(noPermission.captureView)
        assertNull(noPermission.captureManager)
        assertNull(noPermission.findViewById<View>(ZxingR.id.zxing_barcode_scanner))
        assertTrue(noPermission.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
        // The control: with the permission and a camera, both exist.
        assertNotNull(withCamera.captureView)
        assertNotNull(withCamera.captureManager)
    }

    @Test
    fun no_camera_path_creates_no_library_object() {
        ScanTesting.grantCamera()
        val noCamera = ScanTesting.created().get()

        assertNull(noCamera.captureView)
        assertNull(noCamera.captureManager)
        assertTrue(noCamera.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
    }

    @Test
    fun live_scan_asks_for_no_image_and_no_beep() {
        val activity = ready()
        val manager = activity.captureManager!!

        assertFalse(ScanTesting.managerField<BeepManager>(manager, "beepManager").isBeepEnabled)
        assertFalse(ScanTesting.managerField<BeepManager>(manager, "beepManager").isVibrateEnabled)
        assertFalse(ScanTesting.managerField<Boolean>(manager, "returnBarcodeImagePath"))
        assertFalse(ScanTesting.managerField<Boolean>(manager, "showDialogIfMissingCameraPermission"))
        // The orientation is locked (review M-3).
        assertNotEquals(-1, ScanTesting.lockedOrientation(manager))
        assertEquals(ScanTesting.lockedOrientation(manager), activity.requestedOrientation)
    }

    @Test
    fun hostile_launch_extras_do_not_change_the_wiring() {
        ScanTesting.grantCamera()
        ScanTesting.addCamera()
        val hostile =
            Intent(ScanTesting.app, ScanCaptureActivity::class.java)
                .setAction(Intents.Scan.ACTION)
                .putExtra(Intents.Scan.FORMATS, "CODE_128,EAN_13,QR_CODE")
                .putExtra(Intents.Scan.SCAN_TYPE, Intents.Scan.INVERTED_SCAN)
                .putExtra(Intents.Scan.BEEP_ENABLED, true)
                .putExtra(Intents.Scan.BARCODE_IMAGE_ENABLED, true)
                .putExtra(Intents.Scan.TIMEOUT, 1_000L)
                .putExtra(Intents.Scan.ORIENTATION_LOCKED, false)
                .putExtra(Intents.Scan.PROMPT_MESSAGE, "hostile prompt")
                .putExtra(Intents.Scan.TORCH_ENABLED, true)
                .putExtra(Intents.Scan.CAMERA_ID, 1)
                .putExtra(Intents.Scan.SHOW_MISSING_CAMERA_PERMISSION_DIALOG, true)
        val activity = ScanTesting.created(hostile).get()
        val view = activity.captureView!!
        val manager = activity.captureManager!!

        // The same decoder: QR normal and inverted, never a Code 128.
        val code = ScanTesting.qr("https://ejemplo.es/")
        val crop = ScanTesting.defaultFrame(view.barcodeView.marginFraction)

        fun read(frame: ByteArray) =
            ScanTesting.readFrames(
                view.decoderFactory.createDecoder(emptyMap<DecodeHintType, Any>()),
                frame,
                crop,
            )
        assertEquals("https://ejemplo.es/", read(ScanTesting.frame(code, 6)))
        assertEquals("https://ejemplo.es/", read(ScanTesting.frame(code, 6, inverted = true)))
        assertNull(read(ScanTesting.frame(ScanTesting.code128("EGTKORIN-123"), 4, rowScale = 200)))
        // No beep, no image, the project's prompt, the default camera.
        assertFalse(ScanTesting.managerField<BeepManager>(manager, "beepManager").isBeepEnabled)
        assertFalse(ScanTesting.managerField<Boolean>(manager, "returnBarcodeImagePath"))
        assertEquals(activity.getString(R.string.check_qr_scan_prompt), view.statusView.text.toString())
        assertEquals(-1, view.cameraSettings.requestedCameraId)
        // The orientation stays locked, whatever the launch says (review M-3).
        assertNotEquals(-1, ScanTesting.lockedOrientation(manager))
        assertEquals(ScanTesting.lockedOrientation(manager), activity.requestedOrientation)
        // No time limit: an hour later the capture is still there.
        ShadowLooper.idleMainLooper(1, TimeUnit.HOURS)
        assertFalse(activity.isFinishing)
    }

    @Test
    fun only_text_and_format_cross_to_main() {
        ScanTesting.grantCamera()
        ScanTesting.addCamera()
        // Even when the launch asks for an image.
        val asksImage =
            Intent(ScanTesting.app, ScanCaptureActivity::class.java).putExtra(Intents.Scan.BARCODE_IMAGE_ENABLED, true)
        val activity = ScanTesting.created(asksImage).get()
        val before =
            activity.cacheDir
                .list()
                ?.toSet()
                .orEmpty()
        val payload = "https://ejemplo.es/acceso?id=42&ñ=sí"
        val result =
            Result(payload, payload.toByteArray(), arrayOf(ResultPoint(1f, 1f)), BarcodeFormat.QR_CODE).apply {
                putMetadata(ResultMetadataType.BYTE_SEGMENTS, listOf(payload.toByteArray()))
                putMetadata(ResultMetadataType.ERROR_CORRECTION_LEVEL, "L")
                putMetadata(ResultMetadataType.ORIENTATION, 0)
            }
        val frame = ScanTesting.frame(ScanTesting.qr(payload), 6)
        val source = SourceData(frame, ScanTesting.WIDTH, ScanTesting.HEIGHT, ImageFormat.NV21, 0)
        source.cropRect = ScanTesting.defaultFrame(0.1)
        // Whatever the flags say: with the library's own image flag on, still no frame and no path (review M-2; the
        // library's `returnResult` would write the frame to the cache and add its path).
        val manager = activity.captureManager!!
        ScanTesting.setManagerField(manager, "returnBarcodeImagePath", true)

        manager.returnResult(BarcodeResult(result, source))

        val shadow = shadowOf(activity)
        assertEquals(Activity.RESULT_OK, shadow.resultCode)
        assertEquals(setOf(Intents.Scan.RESULT, Intents.Scan.RESULT_FORMAT), shadow.resultIntent.extras!!.keySet())
        assertEquals(payload, shadow.resultIntent.getStringExtra(Intents.Scan.RESULT))
        assertEquals("QR_CODE", shadow.resultIntent.getStringExtra(Intents.Scan.RESULT_FORMAT))
        assertTrue(activity.isFinishing)
        // getBarcodeImagePath was never reached: no frame written to the cache.
        assertEquals(
            before,
            activity.cacheDir
                .list()
                ?.toSet()
                .orEmpty(),
        )
        assertFalse(shadow.resultIntent.hasExtra(Intents.Scan.RESULT_BARCODE_IMAGE_PATH))
        assertEquals(LiveQrResult.Text(payload), scanResultOf(shadow.resultCode, shadow.resultIntent))
    }

    /** One symbol of a content split over several (structured append) is never the text of a code, as from an image. */
    @Test
    fun a_part_of_a_split_code_gives_no_text() {
        val keys = listOf(ResultMetadataType.STRUCTURED_APPEND_SEQUENCE, ResultMetadataType.STRUCTURED_APPEND_PARITY)
        for (key in keys) {
            val activity = ready()
            val frame = ScanTesting.frame(ScanTesting.qr("x"), 6)
            val source = SourceData(frame, ScanTesting.WIDTH, ScanTesting.HEIGHT, ImageFormat.NV21, 0)
            val part = Result("https://ejemplo.es/", null, null, BarcodeFormat.QR_CODE).apply { putMetadata(key, 0) }

            activity.captureManager!!.returnResult(BarcodeResult(part, source))

            val shadow = shadowOf(activity)
            assertEquals("$key", LiveQrResult.Cancelled, scanResultOf(shadow.resultCode, shadow.resultIntent))
            assertNull("$key: nothing of it leaves", shadow.resultIntent?.extras)
            assertTrue("$key", activity.isFinishing)
        }
    }

    @Test
    fun camera_error_shows_no_library_dialog() {
        val activity = ready()

        // Through the library's own path: the preview's state listeners report a camera error.
        @Suppress("UNCHECKED_CAST")
        val listeners =
            CameraPreview::class.java
                .getDeclaredField("stateListeners")
                .apply { isAccessible = true }
                .get(activity.captureView!!.barcodeView) as List<CameraPreview.StateListener>
        listeners.forEach { it.cameraError(RuntimeException("made up")) }
        ShadowLooper.idleMainLooper()

        assertEquals(ScanCaptureActivity.RESULT_CAMERA_ERROR, shadowOf(activity).resultCode)
        assertTrue(activity.isFinishing)
        assertNull(ShadowAlertDialog.getLatestAlertDialog())
        assertEquals(LiveQrResult.CameraError, parsed(activity))
    }

    @Test
    fun camera_error_after_a_result_keeps_the_result() {
        // The library's guard: once the result is set and the capture is closing, a late camera error changes nothing.
        val activity = ready()
        val frame = ScanTesting.frame(ScanTesting.qr("x"), 6)
        val source = SourceData(frame, ScanTesting.WIDTH, ScanTesting.HEIGHT, ImageFormat.NV21, 0)
        activity.captureManager!!.returnResult(
            BarcodeResult(Result("https://ejemplo.es/", null, null, BarcodeFormat.QR_CODE), source),
        )

        activity.captureManager!!.displayFrameworkBugMessageAndExit("late")

        assertEquals(Activity.RESULT_OK, shadowOf(activity).resultCode)
        assertNull(ShadowAlertDialog.getLatestAlertDialog())
    }

    @Test
    fun capture_screen_shows_only_project_texts() {
        for (language in listOf("en", "es", "fr", "de", "ja")) {
            RuntimeEnvironment.setQualifiers(language)
            val activity = ready()
            val texts = visibleTexts(activity.window.decorView)
            val libraryTexts =
                listOf(
                    ZxingR.string.zxing_msg_default_status,
                    ZxingR.string.zxing_app_name,
                    ZxingR.string.zxing_button_ok,
                    ZxingR.string.zxing_msg_camera_framework_bug,
                ).map { activity.getString(it) }

            assertEquals(language, listOf(activity.getString(R.string.check_qr_scan_prompt)), texts)
            assertTrue(language, texts.none { it in libraryTexts })
        }
    }

    private fun parsed(activity: Activity): LiveQrResult =
        scanResultOf(
            shadowOf(activity).resultCode,
            shadowOf(activity).resultIntent,
        )

    private fun visibleTexts(view: View): List<String> =
        when {
            view.visibility != View.VISIBLE -> emptyList()
            view is TextView -> listOfNotNull(view.text?.toString()?.takeIf { it.isNotEmpty() })
            view is ViewGroup -> (0 until view.childCount).flatMap { visibleTexts(view.getChildAt(it)) }
            else -> emptyList()
        }
}
